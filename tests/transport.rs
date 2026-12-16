use elsewire_client::{Error, Http, Transport};
use elsewire_protocol::{Empty, Request, request::Op};
use prost::Message;
use rustls::{ServerConfig, ServerConnection, pki_types::PrivatePkcs8KeyDer};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

fn request() -> Request {
    Request {
        version: 1,
        token: vec![2; 32],
        op: Some(Op::Me(Empty {})),
    }
}

#[test]
fn accepts_origins_only_and_restricts_plaintext() {
    let mut origin = url::Url::parse("https://example.test").unwrap();
    origin.set_password(Some("synthetic")).unwrap();
    for invalid in [
        "http://example.test",
        "http://127.0.0.1.example.test",
        "http://10.0.2.2",
        "https://alice@example.test",
        origin.as_str(),
        "https://chat.test/api",
        "https://chat.test?query",
        "https://chat.test#fragment",
        "https://example.test:0",
        "https:invalid.test",
        "file:///v1",
        "https://bad\nhost.test",
    ] {
        assert!(
            matches!(Http::new(invalid), Err(Error::InvalidServer)),
            "{invalid}"
        );
    }
    assert_eq!(
        Http::new("https://EXAMPLE.test:443/").unwrap().origin(),
        "https://example.test"
    );
    assert_eq!(
        Http::new("http://localhost:9000").unwrap().origin(),
        "http://127.0.0.1:9000"
    );
    assert_eq!(
        Http::new("http://[::1]:8000").unwrap().origin(),
        "http://[::1]:8000"
    );
}

#[test]
fn rejects_redirect_without_sending_the_token_again() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let location = target.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        // Drain the entire POST before closing. A partial read can reset the socket
        // and mask the redirect response when headers and body arrive separately.
        let mut reader = BufReader::new(&client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("POST /v1 "));
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
        }
        let expected = request().encode_to_vec();
        let mut body = vec![0; expected.len()];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(body, expected);
        write!(client,"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{location}/v1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    });
    let outcome = Http::new(&url).unwrap().exchange(&request());
    worker.join().unwrap();
    assert_eq!(outcome, Err(Error::InvalidResponse));
    target.set_nonblocking(true).unwrap();
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn untrusted_certificate_rejected_before_application_data() {
    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    #[allow(deprecated)]
    let config =
        ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert.der().clone()], key.into())
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let worker = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut conn = ServerConnection::new(config.into()).unwrap();
        assert!(conn.complete_io(&mut tcp).is_err());
        assert!(conn.is_handshaking());
    });
    let outcome = Http::new(&url).unwrap().exchange(&request());
    worker.join().unwrap();
    assert_eq!(outcome, Err(Error::Network));
}
