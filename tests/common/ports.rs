//! Loopback ports for a listener that starts later: a gateway process given
//! `GATEWAY_BIND`, a proxy that comes up after a delay.

use std::sync::Mutex;

use tokio::net::TcpSocket;

/// The sockets that keep reserved ports out of everyone else's hands, held
/// until this process exits.
static HELD: Mutex<Vec<TcpSocket>> = Mutex::new(Vec::new());

/// A loopback port this process alone will be given.
///
/// Reading the port of a listener and dropping it reserves nothing: until the
/// child binds, the kernel can hand the same port to another test process, or
/// use it for an outgoing connection. So the socket stays bound. It never
/// listens, so a connect to the port is refused until someone does, and it
/// carries `SO_REUSEADDR`: on Linux an explicit bind that sets it too (tokio's
/// and std's listeners both do) then succeeds beside it, while the kernel's
/// own choice of a free port always skips it.
///
/// Elsewhere that second bind is refused, so the port is released, and only
/// likely to stay free.
pub fn reserve_port() -> u16 {
    let socket = TcpSocket::new_v4().expect("open a socket");
    socket.set_reuseaddr(true).expect("set SO_REUSEADDR");
    socket
        .bind(([127, 0, 0, 1], 0).into())
        .expect("bind an ephemeral port");
    let port = socket.local_addr().expect("bound address").port();
    if cfg!(target_os = "linux") {
        HELD.lock().expect("held sockets").push(socket);
    }
    port
}
