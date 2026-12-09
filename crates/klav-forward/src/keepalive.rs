//! TCP keepalive on the long-lived hops of a call (ADR 0058 §4): the
//! forwarder's channel connections to the proxy, and `klav-nitro-parent`'s
//! TCP sockets on both sides of its relays. A connection that waits minutes
//! for a provider's first byte (a slow prefill) or sits in a silent pause
//! of a stream moves no byte at all; the kernel's probes keep NAT tables
//! and connection trackers on the way from forgetting it, and find a peer
//! that went away without a word.
//!
//! TCP only: never a vsock socket (ADR 0058 §4, audit B8).

use std::time::Duration;

/// Idle time before the first probe (`TCP_KEEPIDLE`, `TCP_KEEPALIVE` on
/// macOS).
pub const IDLE: Duration = Duration::from_secs(60);
/// Time between two probes (`TCP_KEEPINTVL`). The number of probes is the
/// system's (9 on Linux, 8 on macOS): setting it needs `socket2`'s `all`
/// feature, which ADR 0058 §10 keeps out.
pub const INTERVAL: Duration = Duration::from_secs(15);

/// Turns `SO_KEEPALIVE` on for `stream`, with [`IDLE`] and [`INTERVAL`].
pub fn set(stream: &tokio::net::TcpStream) -> std::io::Result<()> {
    let params = socket2::TcpKeepalive::new()
        .with_time(IDLE)
        .with_interval(INTERVAL);
    socket2::SockRef::from(stream).set_tcp_keepalive(&params)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `SO_KEEPALIVE` reads back on, and the times are taken (reading them
    /// back needs `socket2`'s `all` feature).
    #[tokio::test]
    async fn a_tcp_stream_gets_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let stream = tokio::net::TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("connect");
        let sock = socket2::SockRef::from(&stream);
        assert!(!sock.keepalive().expect("read"), "off by default");
        set(&stream).expect("set");
        assert!(sock.keepalive().expect("read"));
    }
}
