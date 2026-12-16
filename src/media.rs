use crate::{Client, Error, Op, Reply, wire};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;

const CHUNK: usize = 256 * 1024;
const MAX_SIZE: u64 = 2_000_000_000;

#[derive(Deserialize)]
pub(crate) struct Staged {
    filename: String,
    mime: String,
    path: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Attachment {
    filename: String,
    mime: String,
    size: u64,
    sha256: [u8; 32],
}

fn valid_name(name: &str, mime: &str) -> bool {
    fn token(value: &str) -> bool {
        value.starts_with(|c: char| c.is_ascii_alphanumeric())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    }
    !matches!(name.trim(), "" | "." | "..")
        && name.len() <= 255
        && !name.contains(['/', '\\'])
        && !name.contains(char::is_control)
        && mime.len() <= 127
        && mime
            .split_once('/')
            .is_some_and(|(kind, sub)| token(kind) && token(sub))
}

fn source(path: &str) -> Result<(File, u64), Error> {
    let file = File::open(path).map_err(|_| Error::FileError)?;
    let metadata = file.metadata().map_err(|_| Error::FileError)?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(Error::InvalidRequest);
    }
    if metadata.len() > MAX_SIZE {
        return Err(Error::FileTooLarge);
    }
    Ok((file, metadata.len()))
}

impl Staged {
    pub fn inspect(
        self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(Attachment, String), Error> {
        if !valid_name(&self.filename, &self.mime) {
            return Err(Error::InvalidRequest);
        }
        let (mut file, size) = source(&self.path)?;
        let mut hash = Context::new(&SHA256);
        let mut buffer = vec![0; CHUNK];
        let mut remaining = size;
        while remaining != 0 {
            if cancelled() {
                return Err(Error::Unauthenticated);
            }
            let count = remaining.min(CHUNK as u64) as usize;
            file.read_exact(&mut buffer[..count])
                .map_err(|_| Error::FileError)?;
            hash.update(&buffer[..count]);
            remaining -= count as u64;
        }
        let mut sha256 = [0; 32];
        sha256.copy_from_slice(hash.finish().as_ref());
        Ok((
            Attachment {
                filename: self.filename,
                mime: self.mime,
                size,
                sha256,
            },
            self.path,
        ))
    }
}

impl TryFrom<wire::Attachment> for Attachment {
    type Error = Error;

    fn try_from(value: wire::Attachment) -> Result<Self, Error> {
        if !valid_name(&value.filename, &value.mime) || !(1..=MAX_SIZE).contains(&value.size) {
            return Err(Error::InvalidResponse);
        }
        Ok(Self {
            filename: value.filename,
            mime: value.mime,
            size: value.size,
            sha256: value
                .sha256
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        })
    }
}

impl Client<'_> {
    pub(crate) fn upload(
        &mut self,
        send: wire::Send,
        attachment: Attachment,
        path: &str,
    ) -> Result<Reply, Error> {
        let (mut file, size) = source(path)?;
        if size != attachment.size {
            return Err(Error::Conflict);
        }
        let mut hash = Context::new(&SHA256);
        let mut offset = 0;
        loop {
            let mut data = vec![0; (size - offset).min(CHUNK as u64) as usize];
            file.read_exact(&mut data).map_err(|_| Error::FileError)?;
            hash.update(&data);
            let next = offset + data.len() as u64;
            // Do not submit a final chunk if the staged copy changed after queueing.
            if next == size && hash.clone().finish().as_ref() != attachment.sha256 {
                return Err(Error::Conflict);
            }
            let reply = self.transmit(Op::Upload(wire::Upload {
                recipient: send.recipient.clone(),
                request_id: send.request_id.clone(),
                text: send.text.clone(),
                attachment: Some(wire::Attachment {
                    filename: attachment.filename.clone(),
                    mime: attachment.mime.clone(),
                    size,
                    sha256: attachment.sha256.to_vec(),
                }),
                offset,
                data,
            }))?;
            if next == size {
                return Ok(reply);
            }
            crate::expect_ok(reply)?;
            offset = next;
        }
    }

    pub(crate) fn download(&mut self, message_id: u64, path: &Path) -> Result<(), Error> {
        let attachment = self
            .active()?
            .messages
            .iter()
            .find(|m| message_id != 0 && m.id == message_id)
            .and_then(|m| m.attachment.clone())
            .ok_or(Error::NotFound)?;
        let directory = path.parent().ok_or(Error::InvalidRequest)?;
        let mut file = NamedTempFile::new_in(directory).map_err(|_| Error::FileError)?;
        let mut hash = Context::new(&SHA256);
        let mut offset = 0;
        while offset < attachment.size {
            let Reply::Chunk(chunk) =
                self.rpc(Op::Download(wire::Download { message_id, offset }))?
            else {
                return Err(Error::InvalidResponse);
            };
            let count = (attachment.size - offset).min(CHUNK as u64);
            if chunk.data.len() as u64 != count {
                return Err(Error::InvalidResponse);
            }
            hash.update(&chunk.data);
            file.write_all(&chunk.data).map_err(|_| Error::FileError)?;
            offset += count;
        }
        if hash.finish().as_ref() != attachment.sha256 {
            return Err(Error::InvalidResponse);
        }
        if (self.cancelled)() {
            return Err(Error::Unauthenticated);
        }
        // Never expose partial bytes or overwrite another download.
        file.as_file().sync_all().map_err(|_| Error::FileError)?;
        file.persist_noclobber(path).map_err(|_| Error::FileError)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Transport, execute_until};
    use serde_json::json;
    use std::cell::Cell;

    #[test]
    fn reject_blank_and_dot_names_before_staging() {
        for name in [" ", " . ", ".. ", "\u{2003}.."] {
            assert!(!valid_name(name, "application/octet-stream"));
        }
        assert!(valid_name("a b.txt", "text/plain"));
    }

    struct StopAfterFirst(Cell<bool>);

    impl Transport for StopAfterFirst {
        fn origin(&self) -> &str {
            "https://example.test"
        }

        fn exchange(&self, request: &wire::Request) -> Result<wire::Response, Error> {
            assert!(matches!(&request.op, Some(Op::Upload(part)) if part.offset == 0));
            assert!(!self.0.replace(true));
            Ok(wire::Response {
                result: Some(Reply::Ok(wire::Empty {})),
            })
        }
    }

    #[test]
    fn cancellation_interrupts_hashing_and_upload_without_losing_the_outbox() {
        let transport = StopAfterFirst(Cell::new(false));
        let profile = |id| json!({"instance":"example.test","id":id,"username":"test","display_name":"Test","bio":""});
        let state = json!({
            "version":2,"origin":transport.origin(),"me":profile(1),"peers":[profile(2)],
            "token":vec![1; 32],"expires_at_ms":1,"cursor":10,"messages":[],"receipts":[]
        })
        .to_string();
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&vec![4; CHUNK + 1]).unwrap();
        let queue = json!({"op":"queue","peer":2,"attachment":{
            "path":file.path(),"filename":"example.txt","mime":"text/plain"
        }});
        let cancelled = execute_until(&transport, &state, queue.clone(), &mut || true);
        assert_eq!(cancelled["error"], "unauthenticated");
        assert_eq!(cancelled["messages"], json!([]));
        let queued = crate::execute(&transport, &state, queue);
        let retry = json!({"op":"retry","request_id":queued["request_id"]});
        let stopped = execute_until(
            &transport,
            queued["state"].as_str().unwrap(),
            retry,
            &mut || transport.0.get(),
        );
        assert!(transport.0.get());
        assert_eq!(stopped["error"], "unauthenticated");
        assert_eq!(stopped["state"], queued["state"]);
        assert!(file.path().exists());
    }
}
