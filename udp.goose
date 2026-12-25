// webrtc.udp: the protocols over UDP sockets, on goose-net, for the
// tests, the interop programs and programs that want a quick connection.
// It is webrtc's only module with sockets and the only one that needs a
// package besides goose-crypto: the protocols take datagrams and
// addresses (webrtc.addr) and leave the I/O to the caller, so a program
// with sockets of its own (an embedder with its own event loop) never
// imports this, and never needs goose-net.
//
//   ICE: an agent's sockets, one per base (ice_bind); a step that sends,
//        waits, reads and fires timers (ice_step); data on the selected
//        pair (ice_send); the machine's addresses (ice_local_addresses).
//   STUN: a STUN server's address by name (stun_server_addr), and a
//        Binding request over a socket for the address it sees
//        (stun_binding).
//   DTLS: a DtlsConn over a socket of its own, no ICE in between
//        (dtls_dial, dtls_accept, dtls_step, dtls_step_to).
//
// goose-net's addresses have webrtc.addr's fields; addr_from_net,
// addr_port_from_net and their _to_net twins convert.
//
//   import net from "SorinS/goose-net@v1.0.0";   // the root declares it too
//   import webrtc.udp;

namespace webrtc;

import std;
import os;
import net from "SorinS/goose-net@v1.0.0";
import net;
import net.ip;
import addr;
import stun;
import ice;
import dtls;

// --- Addresses ------------------------------------------------------------------------

fn addr_from_net(a: const net::Addr&) -> Addr { Addr { ip: a.ip, kind: a.kind, zone: a.zone } }
fn addr_to_net(a: const Addr&) -> net::Addr { net::Addr { ip: a.ip, kind: a.kind, zone: a.zone } }

fn addr_port_from_net(ap: const net::AddrPort&) -> AddrPort { AddrPort { addr: addr_from_net(ap.addr), port: ap.port } }
fn addr_port_to_net(ap: const AddrPort&) -> net::AddrPort { net::AddrPort { addr: addr_to_net(ap.addr), port: ap.port } }

// --- ICE ------------------------------------------------------------------------------

// The sockets of an agent, one per base, in the order of the bases.
struct IceSockets { fds: i64[..8] }

fn ice_now() -> i64 { time_ns() / 1000 }

// The machine's addresses to gather host candidates on. goose-net has no
// list of interfaces, so this is the address the system would send from
// toward the Internet, IPv4 and IPv6 (a UDP socket "connected" to a
// public address and asked its local address: no datagram goes out),
// and with `loopback` 127.0.0.1 too.
fn ice_local_addresses(loopback: bool) -> Addr[>..] {
    var out: Addr[>..] = [];
    let probes: const u8[:][2] = ["192.0.2.1", "2001:db8::1"];
    for p in probes {
        let fd = net::dial_udp(p, 9);
        if fd < 0 { continue; }
        let ap, e = net::local_addr(fd);
        net::close(fd);
        if e < 0 { continue; }
        let a = net::unmap(ap.addr);
        if a.kind == 0 || net::is_unspecified(a) || net::is_loopback(a) { continue; }
        out.push(addr_from_net(a));
    }
    if loopback {
        let lo = net::addr_v4(127, 0, 0, 1);
        out.push(addr_from_net(lo));
    }
    return out;
}

// A socket on addr (an address as text), its port the first free one in
// port_min..port_max (port_min 0: one the system picks), and its host
// candidate: the base, or a net error.
fn ice_bind(a: IceAgent&, s: IceSockets&, addr: const u8[:], port_min: i64, port_max: i64) -> i64 {
    if s.fds.len >= s.fds.cap { return net::ERR_ARG; }
    var fd: i64 = -1;
    if port_min == 0 {
        fd = net::listen_udp(addr, 0);
    } else {
        let span = port_max - port_min + 1;
        let start = (ice_random_u64() % span as! u64) as! i64;
        for i in span {
            fd = net::listen_udp(addr, port_min + (start + i) % span);
            if fd >= 0 { break; }
        }
    }
    if fd < 0 { return fd; }
    let ap, e = net::local_addr(fd);
    if e < 0 { net::close(fd); return e; }
    let host = addr_port_from_net(ap);
    let b = ice_add_host(a, host);
    if b < 0 { net::close(fd); return net::ERR_ARG; }
    s.fds.push(fd);
    return b;
}

// What the agent has to send, sent.
fn ice_flush(s: const IceSockets&, a: IceAgent&) {
    for k in 64 {
        let d, base, to = ice_poll(a, ice_now());
        if d.len == 0 { break; }
        if base < 0 || base >= s.fds.len { continue; }
        let dst = addr_port_to_net(to);
        let n = net::send_to(s.fds[base], d, dst);
    }
}

// One round: what the agent has goes out, the sockets are waited on up
// to max_ms (less when a timer is due sooner), every datagram there is
// taken, timers fire, what the agent has goes out again. A datagram that
// is the caller's (not STUN, from the peer) is given to the block.
fn ice_step<F>(s: const IceSockets&, a: IceAgent&, max_ms: i64) {
    ice_flush(s, a);
    let now0 = ice_now();
    var timeout = max_ms;
    let t = ice_next_timeout(a);
    if t != 0 { timeout = ::max(::min((t - now0 + 999) / 1000, max_ms), 1); }
    var want: u8[8] = [0; 8];
    var ready: u8[8] = [0; 8];
    for i in s.fds.len { want[i] = net::WANT_READ; }
    var buf: u8[2048] = [0; 2048];
    let n = net::poll(s.fds, want[..s.fds.len], ready[..s.fds.len], ::max(timeout, 1) as! i32);
    if n > 0 {
        for b in s.fds.len {
            if ready[b] == 0 { continue; }
            for j in 64 {
                let got, from = net::recv_from(s.fds[b], buf, -1);
                if got <= 0 { break; }
                let d = buf[..got];
                let src = addr_port_from_net(from);
                if ice_recv(a, b, src, d, ice_now()) == ICE_RECV_DATA { F(d); }
            }
        }
    }
    ice_on_timeout(a, ice_now());
    ice_flush(s, a);
}

// data on the selected pair: its length, or a net error (net::ERR_ARG
// with no route).
fn ice_send(s: const IceSockets&, a: const IceAgent&, data: const u8[:]) -> i64 {
    let base, to, ok = ice_route(a);
    if !ok || base < 0 || base >= s.fds.len { return net::ERR_ARG; }
    let dst = addr_port_to_net(to);
    return net::send_to(s.fds[base], data, dst);
}

fn ice_close_sockets(s: IceSockets&) {
    for fd in s.fds { net::close(fd); }
    s.fds.clear();
}

// --- STUN -----------------------------------------------------------------------------

// A STUN server's address: host (a name or an address) and port, the
// first IPv4 address the resolver has (else the first), and whether it
// resolved.
fn stun_server_addr(host: const u8[:], port: i64) -> AddrPort, bool {
    var ap = stun_no_addr_port();
    let addrs, e = net::lookup_host(host);
    if e < 0 || addrs.len == 0 { return ap, false; }
    let first = net::unmap(addrs[0]);
    ap.addr = addr_from_net(first);
    for a in addrs {
        let u = net::unmap(a);
        if u.kind == 4 { ap.addr = addr_from_net(u); break; }
    }
    ap.port = port;
    return ap, true;
}

// A Binding request from the socket fd (a listen_udp one) to server, sent
// again as RFC 8489 has it until a response comes or timeout_ms passes:
// the address the server saw (XOR-MAPPED-ADDRESS, else MAPPED-ADDRESS)
// and 0; net::ERR_TIMEOUT; or net::ERR_IO for an error response or a
// response without an address. Datagrams from elsewhere, or not this
// transaction's, are dropped.
fn stun_binding(fd: i64, server: const AddrPort&, timeout_ms: i64) -> AddrPort, i64 {
    let to = addr_port_to_net(server);
    var req: u8[>..] = [];
    stun_begin(req, STUN_BINDING_REQUEST, stun_new_tid());
    stun_add_fingerprint(req);
    let start = time_ns() / 1000;
    let deadline = start + timeout_ms * 1000;
    var t = stun_transaction(req, start);
    var buf: u8[1500] = [0; 1500];
    loop {
        let now = time_ns() / 1000;
        if stun_tx_due(t, now) { let n = net::send_to(fd, t.req, to); }
        if t.state == STUN_TX_TIMEOUT || now >= deadline { return stun_no_addr_port(), net::ERR_TIMEOUT; }
        let wait = ::max(::min(t.next, deadline) - now, 1000);
        let n, from = net::recv_from(fd, buf, ((wait + 999) / 1000) as! i32);
        if n <= 0 { continue; }
        let d = buf[..n];
        let m, ok = stun_decode(d);
        let src = addr_port_from_net(from);
        if !ok || !stun_same_addr_port(src, server) { continue; }
        if !stun_tx_answer(t, m) { continue; }
        if stun_class(m.typ) == STUN_CLASS_ERROR { return stun_no_addr_port(), net::ERR_IO; }
        let x, has_x = stun_xor_mapped_address(m, d);
        if has_x { return x, 0; }
        let a, has_a = stun_mapped_address(m, d);
        if has_a { return a, 0; }
        return stun_no_addr_port(), net::ERR_IO;
    }
}

// --- DTLS -----------------------------------------------------------------------------

// A DtlsConn over a UDP socket, for tests and programs that have no ICE
// in between. A client is a connection on a dial_udp socket; a server
// takes its one peer on a listen_udp socket, answering ClientHellos with
// HelloVerifyRequests and keeping nothing until one comes back with its
// cookie. Both are driven by a step: what the connection has to send goes
// out, the socket is waited on until a datagram or the next timer, and
// timers fire.
//
//   var c, fd, e = webrtc::dtls_dial("127.0.0.1", 42001, cfg, 5000);
//   webrtc::dtls_send(c, "hello");
//   loop { if webrtc::dtls_step(fd, c, 100) != 0 { break; } let d, ok = webrtc::dtls_read(c); ... }
//
//   let l = net::listen_udp("127.0.0.1", 42001);
//   var s, peer, e = webrtc::dtls_accept(l, cfg, 5000);
//   loop { webrtc::dtls_step_to(l, s, peer, 100); ... }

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
