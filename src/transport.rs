use crate::Error;
use elsewire_protocol::{Request, Response};
use prost::Message;
use std::time::Duration;
use url::{Host, Url};

/// A transport targets one fixed origin. Its identity also scopes persisted sessions.
pub trait Transport {
    /// Canonical origin including any non-default port.
    fn origin(&self) -> &str;
    /// Perform one RPC. The caller owns retry and failure semantics.
    fn exchange(&self, request: &Request) -> Result<Response, Error>;
}

/// HTTPS with public root certificates and no redirects or environment proxy.
pub struct Http {
    origin: String,
    agent: ureq::Agent,
}

impl Http {
    /// Select an instance. Plain HTTP is restricted to local development targets.
    pub fn new(server: &str) -> Result<Self, Error> {
        Self::with_timeout(server, Duration::from_secs(10))
    }

    pub(crate) fn with_timeout(server: &str, timeout: Duration) -> Result<Self, Error> {
        let mut url = Url::parse(server).map_err(|_| Error::InvalidServer)?;
        if url.scheme() == "http" && url.host_str() == Some("localhost") {
            // Keep the development exemption independent of DNS.
            url.set_host(Some("127.0.0.1"))
                .map_err(|_| Error::InvalidServer)?;
        }
        let local = match url.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if !(url.scheme() == "https" || url.scheme() == "http" && local)
            || !server.starts_with(&format!("{}://", url.scheme()))
            || server.contains('@')
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || url.port() == Some(0)
            || server.chars().any(|c| c.is_control() || c == '\\')
        {
            return Err(Error::InvalidServer);
        }
        // Keep the NDK build to a single C toolchain. ring has no post-quantum suites.
        #[allow(deprecated)]
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(rustls::crypto::ring::default_provider().into())
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(timeout))
            .build()
            .into();
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            agent,
        })
    }
}

impl Transport for Http {
    fn origin(&self) -> &str {
        &self.origin
    }

    fn exchange(&self, request: &Request) -> Result<Response, Error> {
        let mut response = self
            .agent
            .post(format!("{}/v1", self.origin))
            .header("Content-Type", "application/x-protobuf")
            .send(request.encode_to_vec().as_slice())
            .map_err(|_| Error::Network)?;
        match response.status().as_u16() {
            200 => {}
            429 => return Err(Error::RateLimited),
            500..=599 => return Err(Error::Unavailable),
            _ => return Err(Error::InvalidResponse),
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(512 * 1024)
            .read_to_vec()
            .map_err(|_| Error::Network)?;
        Response::decode(bytes.as_slice()).map_err(|_| Error::InvalidResponse)
    }
}
