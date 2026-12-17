//! Optional same-LAN media path. Only construct after mutual contact consent.
//! The caller authenticates each datagram before selecting this path.
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};

pub(super) struct Direct {
    socket: UdpSocket,
    local: SocketAddrV4,
    peer: Option<SocketAddrV4>,
}

fn lan_address() -> Option<Ipv4Addr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // UDP connect selects the default route without sending any traffic.
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let SocketAddr::V4(addr) = probe.local_addr().ok()? else {
        return None;
    };
    addr.ip().is_private().then_some(*addr.ip())
}

impl Direct {
    pub(super) fn bind(loopback: bool) -> Option<Self> {
        let ip = if loopback {
            Ipv4Addr::LOCALHOST
        } else {
            lan_address()?
        };
        let socket = UdpSocket::bind((ip, 0)).ok()?;
        socket.set_nonblocking(true).ok()?;
        socket.set_ttl(1).ok()?;
        let SocketAddr::V4(local) = socket.local_addr().ok()? else {
            return None;
        };
        Some(Self {
            socket,
            local,
            peer: None,
        })
    }

    pub(super) fn candidate(&self) -> [u8; 6] {
        let [a, b, c, d] = self.local.ip().octets();
        let [hi, lo] = self.local.port().to_be_bytes();
        [a, b, c, d, hi, lo]
    }

    pub(super) fn set_peer(&mut self, candidate: &[u8]) -> bool {
        let &[a, b, c, d, hi, lo] = candidate else {
            return false;
        };
        let remote = SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), u16::from_be_bytes([hi, lo]));
        if let Some(pinned) = self.peer {
            return pinned == remote;
        }
        let local = *self.local.ip();
        // Keep probes on a narrow local segment. Never accept a public,
        // multicast, gateway broadcast or arbitrary loopback alias.
        if remote == self.local
            || remote.port() < 1024
            || d == 0
            || d == 255
            || local.octets()[..3] != [a, b, c]
            || (local.is_loopback() && *remote.ip() != Ipv4Addr::LOCALHOST)
        {
            return false;
        }
        if self.socket.connect(remote).is_err() {
            return false;
        }
        self.peer = Some(remote);
        true
    }

    pub(super) fn send(&self, packet: &[u8]) -> bool {
        self.peer.is_some()
            && (1..=1400).contains(&packet.len())
            && self.socket.send(packet).is_ok_and(|n| n == packet.len())
    }

    pub(super) fn receive(&self, out: &mut [u8; 1401]) -> Option<usize> {
        self.peer?;
        let n = self.socket.recv(out).ok()?;
        (1..=1400).contains(&n).then_some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_pinned_local_endpoint_can_send_and_receive() {
        let mut a = Direct::bind(true).unwrap();
        let mut b = Direct::bind(true).unwrap();
        assert!(!a.send(b"unbound"));
        for bad in [
            &[127, 0, 0, 2, 232, 41][..],
            &[192, 0, 2, 1, 232, 41],
            &[127, 0, 0, 1, 0, 80],
            &[0; 4],
            &a.candidate(),
        ] {
            assert!(!a.set_peer(bad));
        }
        assert!(a.set_peer(&b.candidate()));
        assert!(b.set_peer(&a.candidate()));
        assert!(!a.set_peer(&a.candidate()));
        assert!(!a.send(&[0; 1401]));
        assert!(a.send(b"frame"));
        let mut buf = [0; 1401];
        for _ in 0..100 {
            if let Some(n) = b.receive(&mut buf) {
                assert_eq!(&buf[..n], b"frame");
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("no local datagram");
    }
}
