// webrtc.dtls_udp: a DtlsConn over a UDP socket, through net, for tests
// and programs that have no ICE in between. A client is a connection on a
// dial_udp socket; a server takes its one peer on a listen_udp socket,
// answering ClientHellos with HelloVerifyRequests and keeping nothing
// until one comes back with its cookie. Both are driven by a step: what
// the connection has to send goes out, the socket is waited on until a
// datagram or the next timer, and timers fire.
//
//   var c, fd, e = webrtc::dtls_dial("127.0.0.1", 42001, cfg, 5000);
//   webrtc::dtls_send(c, "hello");
//   loop { if webrtc::dtls_step(fd, c, 100) != 0 { break; } let d, ok = webrtc::dtls_read(c); ... }
//
//   let l = net::listen_udp("127.0.0.1", 42001);
//   var s, peer, e = webrtc::dtls_accept(l, cfg, 5000);
//   loop { webrtc::dtls_step_to(l, s, peer, 100); ... }

namespace webrtc;

import std;
import net from "SorinS/goose-net@v0.9.8";
import net;
import dtls;

let DTLS_ERR_CLOSED: i64 = -100;           // the connection failed or closed

fn dtls_now_us() -> i64 { time_ns() / 1000 }

// The milliseconds to wait for a datagram: until the connection's next
// timer, at most max_ms, at least 1 when a timer is set.
fn dtls_wait_ms(c: const DtlsConn&, now: i64, max_ms: i64) -> i32 {
    let t = dtls_next_timeout(c);
    if t == 0 { return max_ms as! i32; }
    let ms = (t - now + 999) / 1000;
    return ::max(::min(ms, max_ms), 1) as! i32;
}

// Sends what the connection has: on a dial_udp socket (to none) or to a
// peer on a listen_udp one.
fn dtls_flush(fd: i64, c: DtlsConn&) {
    for k in 4096 {
        let d = dtls_poll(c, dtls_now_us());
        if d.len == 0 { break; }
        let n = net::send(fd, d);
    }
}

fn dtls_flush_to(fd: i64, c: DtlsConn&, to: const net::AddrPort&) {
    for k in 4096 {
        let d = dtls_poll(c, dtls_now_us());
        if d.len == 0 { break; }
        let n = net::send_to(fd, d, to);
    }
}

fn dtls_fire(c: DtlsConn&) {
    let now = dtls_now_us();
    let t = dtls_next_timeout(c);
    if t != 0 && t <= now { dtls_on_timeout(c, now); }
}

// One round on a client connection: send, wait up to max_ms for a
// datagram (less when a timer is due sooner), take every datagram there,
// fire the timers, send again. 0, or DTLS_ERR_CLOSED once the connection
// has failed or closed.
fn dtls_step(fd: i64, c: DtlsConn&, max_ms: i64) -> i64 {
    dtls_flush(fd, c);
    var buf: u8[2048] = [0; 2048];
    var timeout = dtls_wait_ms(c, dtls_now_us(), max_ms);
    loop {
        let n = net::recv(fd, buf, timeout);
        if n <= 0 { break; }
        dtls_recv(c, buf[..n], dtls_now_us());
        timeout = -1;                     // then whatever else is waiting, without waiting
    }
    dtls_fire(c);
    dtls_flush(fd, c);
    return if dtls_failed(c) || dtls_closed(c) { DTLS_ERR_CLOSED } else { 0 };
}

// The same for a server's connection to its peer on a listen_udp socket;
// datagrams from elsewhere are dropped.
fn dtls_step_to(fd: i64, c: DtlsConn&, peer: const net::AddrPort&, max_ms: i64) -> i64 {
    dtls_flush_to(fd, c, peer);
    var buf: u8[2048] = [0; 2048];
    var timeout = dtls_wait_ms(c, dtls_now_us(), max_ms);
    loop {
        let n, from = net::recv_from(fd, buf, timeout);
        if n <= 0 { break; }
        if from == peer { dtls_recv(c, buf[..n], dtls_now_us()); }
        timeout = -1;
    }
    dtls_fire(c);
    dtls_flush_to(fd, c, peer);
    return if dtls_failed(c) || dtls_closed(c) { DTLS_ERR_CLOSED } else { 0 };
}

// A connection to host:port with its handshake done within timeout_ms:
// the connection, its socket and 0; or an error (net's for the socket,
// DTLS_ERR_CLOSED for a handshake that failed, net::ERR_TIMEOUT).
fn dtls_dial(host: const u8[:], port: i64, cfg: const DtlsConfig&, timeout_ms: i64) -> DtlsConn, i64, i64 {
    var c = dtls_client(cfg, dtls_now_us());
    let fd = net::dial_udp(host, port);
    if fd < 0 { return c, fd, fd; }
    let deadline = dtls_now_us() + timeout_ms * 1000;
    while !dtls_connected(c) {
        if dtls_step(fd, c, 50) != 0 { net::close(fd); return c, -1, DTLS_ERR_CLOSED; }
        if dtls_now_us() > deadline { net::close(fd); return c, -1, net::ERR_TIMEOUT; }
    }
    dtls_flush(fd, c);
    return c, fd, 0;
}

// The first client to complete a handshake on a listen_udp socket,
// within timeout_ms: its connection, its address and 0; or an error.
// ClientHellos without a good cookie get a HelloVerifyRequest and leave
// no state; the first with one makes the connection.
fn dtls_accept(fd: i64, cfg: const DtlsConfig&, timeout_ms: i64) -> DtlsConn, net::AddrPort, i64 {
    var c = dtls_server(cfg, "", dtls_now_us());
    var peer = net::AddrPort { addr: net::Addr { .. }, port: 0 };
    let deadline = dtls_now_us() + timeout_ms * 1000;
    var buf: u8[2048] = [0; 2048];
    loop {
        if dtls_now_us() > deadline { return c, peer, net::ERR_TIMEOUT; }
        let n, from = net::recv_from(fd, buf, 50);
        if n <= 0 { continue; }
        let name = net::addr_port_string(from);
        let reply, accept = dtls_hello_verify(cfg, name, buf[..n]);
        if reply.len > 0 { let sent = net::send_to(fd, reply, from); }
        if accept {
            c = dtls_server(cfg, name, dtls_now_us());
            peer = from;
            dtls_recv(c, buf[..n], dtls_now_us());
            break;
        }
    }
    while !dtls_connected(c) {
        if dtls_step_to(fd, c, peer, 50) != 0 { return c, peer, DTLS_ERR_CLOSED; }
        if dtls_now_us() > deadline { return c, peer, net::ERR_TIMEOUT; }
    }
    dtls_flush_to(fd, c, peer);
    return c, peer, 0;
}
