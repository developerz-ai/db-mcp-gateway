//! `common::ports::reserve_port` against the kernel: a reserved port is out of
//! everyone's reach but the listener that asks for it by number.

#![cfg(target_os = "linux")]

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

use tokio::net::TcpSocket;

use crate::common::ports::reserve_port;

/// Bind `port` without `SO_REUSEADDR`: the conflict rule the kernel applies
/// when it picks a port itself, for a `:0` bind or an outgoing connection.
fn taken(port: u16) -> bool {
    let socket = TcpSocket::new_v4().expect("socket");
    socket.set_reuseaddr(false).expect("clear SO_REUSEADDR");
    match socket.bind(loopback(port)) {
        Ok(()) => false,
        Err(err) if err.kind() == ErrorKind::AddrInUse => true,
        Err(err) => panic!("bind {port}: {err}"),
    }
}

fn loopback(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

#[test]
fn a_reserved_port_is_refused_to_everyone_but_the_listener_that_names_it() {
    let port = reserve_port();
    assert!(taken(port), "the reservation did not outlive the call");
    let refused = TcpStream::connect(loopback(port)).expect_err("nothing listens yet");
    assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);

    // What a gateway child does with GATEWAY_BIND, and once more after it
    // went away: a proxy that comes back up.
    for _ in 0..2 {
        let listener = TcpListener::bind(loopback(port)).expect("bind the reserved port");
        TcpStream::connect(loopback(port)).expect("the listener answers");
        drop(listener);
        assert!(taken(port), "the listener took the reservation with it");
    }
}
