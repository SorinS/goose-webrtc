// The Goose side of the SCTP and data channel interop with pion
// (test/interop/sctp, a Go program): an association over plain UDP on
// 127.0.0.1, driven here by the clock and recv_from, against pion's.
// Either side may be the SCTP client; run both ways with
// test/interop/sctp/run.sh, or by hand:
//
//   (cd test/interop/sctp && go run . server 44001 44002) &
//   goose test/interop_sctp.goose -- client 44002 44001
//
// It does what the Go program does: echoes every message on the channels
// pion opens until pion closes them, and opens channels of its own
// (reliable ordered, reliable unordered, partially reliable with no
// retransmissions; and the pre-negotiated one, id 100), sends text and
// binary messages on them (empty, small, 100 KiB, 200 KiB), checks the
// echoes and closes them. The client then shuts the association down.
// Exit status 0 means all passed. With lossy as a fourth argument, 3% of
// the packets are dropped each way, here, until the end begins (pion's
// side exits after its last packet, so that one must arrive): what pion
// and goose do to
// recover (gap blocks, fast retransmit, T3, FORWARD TSN) meets the other's,
// and the partially reliable channels may bring back fewer echoes, each
// whole and in order.

import std;
import os;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v0.9.8";
import net from "SorinS/goose-net@v0.9.8";
import webrtc.sctp;
import webrtc.datachannel;

fn fail(what: const u8[:]) {
    print("goose: FAIL ", what);
    exit(1);
}

fn now_us() -> i64 { ::clock_ns() / 1000 }

var seed: u64 = 99;
fn rnd(n: i64) -> i64 {
    seed = seed * 6364136223846793005 + 1442695040888963407;
    return ((seed >> 33) % n as! u64) as! i64;
}

let N_MSG = 6;

// Message i of those each side sends on its channels (even ones as text).
fn message(i: i64) -> u8[>..] {
    var m: u8[>..] = [];
    if i == 0 { m.append("hello from goose"); }
    if i == 2 { for j in 5 { m.push((j + 1) as! u8); } }
    if i == 3 { for j in 100 * 1024 + 17 { m.push((j % 251) as! u8); } }
    if i == 4 { for j in 200 * 1024 { m.push((j % 241) as! u8); } }
    if i == 5 { m.append("last"); }
    return m;
}

// One of our channels: the next message to send, the echoes seen.
struct Own { id: i64, ordered: bool, label: u8[..32], sent: i64, echoed: i64, seen: bool[6], closing: bool, closed: bool,
             last: i64, last_at: i64 }

// Echoes that did not fit in the send queue yet, in order.
struct Pend { id: i64, text: bool, off: i64, len: i64 }

fn main() {
    let args = ::args();
    if (args.len != 4 && args.len != 5) || (args[1] != "client" && args[1] != "server") {
        print("usage: goose interop_sctp.goose -- client|server <local-port> <remote-port> [lossy]");
        exit(2);
    }
    let is_client = args[1] == "client";
    let loss = if args.len == 5 && args[4] == "lossy" { 3 } else { 0 };
    let lport, ok1 = ::parse_int(args[2]);
    let rport, ok2 = ::parse_int(args[3]);
    let fd = net::listen_udp("127.0.0.1", lport);
    if fd < 0 { fail("a UDP socket"); }
    let to = net::AddrPort { addr: net::addr_v4(127, 0, 0, 1), port: rport };
    let cfg = webrtc::sctp_config();
    let t0 = now_us();
    var a = if is_client { webrtc::sctp_client(cfg, t0) } else { webrtc::sctp_server(cfg, t0) };
    var d = webrtc::dc_new(is_client);
    var ncfg = webrtc::dc_config("negotiated");
    ncfg.negotiated = true;
    ncfg.id = 100;
    if webrtc::dc_open(d, a, ncfg, t0) != 100 { fail("the pre-negotiated channel"); }
    var own: Own[3] = [Own { id: -1, ordered: true, label: "goose-reliable", sent: 0, echoed: 0, seen: [false; 6], closing: false, closed: false, last: -1, last_at: 0 },
                       Own { id: -1, ordered: false, label: "goose-unordered", sent: 0, echoed: 0, seen: [false; 6], closing: false, closed: false, last: -1, last_at: 0 },
                       Own { id: -1, ordered: true, label: "goose-rexmit", sent: 0, echoed: 0, seen: [false; 6], closing: false, closed: false, last: -1, last_at: 0 }];
    var neg_ok = !is_client;
    var neg_sent = false;
    var peer_opened = 0;
    var peer_closed = 0;
    var echoed_n: i64 = 0;
    var arena: u8[>..] = [];
    var backlog: Pend[>..<] = [];
    var shut = false;
    var buf: u8[65536] = [0; 65536];
    let deadline = t0 + 60000000;
    var up_said = false;
    loop {
        let now = now_us();
        if now > deadline {
            // What the association knows of its streams' resets.
            for k in 3 { print("goose: ", own[k].label, " stream ", own[k].id, " flags ", a.sflags[own[k].id], " state ", webrtc::dc_state(d, own[k].id)); }
            print("goose: ", webrtc::sctp_state_name(a), ", requests waiting ", a.pend.len, ", ours out ", a.reconf_out,
                  ", to ask ", a.reset_want.len, ", next peer request ", a.peer_reconf_next - a.rcv_cum, " past the cumulative TSN");
            fail("timed out");
        }
        // Everything due goes out.
        loop {
            let p = webrtc::sctp_poll(a, now);
            if p.len == 0 { break; }
            if shut || a.state >= webrtc::SCTP_SHUTDOWN_PENDING || rnd(100) >= loss { let r = net::send_to(fd, p, to); }
        }
        if webrtc::sctp_closed(a) { break; }
        // Wait for a packet or the next timer.
        var wait: i64 = 20;
        let t = webrtc::sctp_next_timeout(a);
        if t != 0 { wait = ::max(::min((t - now) / 1000, 20), 0); }
        let n, from = net::recv_from(fd, buf, if wait == 0 { -1 } else { wait as! i32 });
        let now2 = now_us();
        if n > 0 && (shut || a.state >= webrtc::SCTP_SHUTDOWN_PENDING || rnd(100) >= loss) { webrtc::sctp_recv(a, buf[..n], now2); }
        let t2 = webrtc::sctp_next_timeout(a);
        if t2 != 0 && t2 <= now2 { webrtc::sctp_on_timeout(a, now2); }
        if !webrtc::sctp_established(a) { continue; }
        if !up_said {
            up_said = true;
            print("goose: association up (goose the ", args[1], ")");
            // Our channels: ids by our role.
            var c0 = webrtc::dc_config("goose-reliable");
            c0.protocol.append("echo");
            var c1 = webrtc::dc_config("goose-unordered");
            c1.channel_type = webrtc::DC_RELIABLE_UNORDERED;
            var c2 = webrtc::dc_config("goose-rexmit");
            c2.channel_type = webrtc::DC_PARTIAL_RELIABLE_REXMIT;
            own[0].id = webrtc::dc_open(d, a, c0, now2);
            own[1].id = webrtc::dc_open(d, a, c1, now2);
            own[2].id = webrtc::dc_open(d, a, c2, now2);
            for k in 3 { if own[k].id < 0 { fail("opening a channel"); } }
        }
        // Our messages, as the send queue takes them; echoes held back first.
        while backlog.len > 0 {
            let b = backlog[0];
            let r = webrtc::dc_send(d, a, b.id, arena[b.off..b.off + b.len], b.text, now2);
            if r == webrtc::SCTP_ERR_FULL { break; }
            for i in backlog.len - 1 { backlog[i] = backlog[i + 1]; }
            let x = backlog.pop();
        }
        for k in 3 {
            while own[k].sent < N_MSG && backlog.len == 0 {
                let r = webrtc::dc_send(d, a, own[k].id, message(own[k].sent), own[k].sent % 2 == 0, now2);
                if r == webrtc::SCTP_ERR_FULL { break; }
                if r != 0 { fail("sending"); }
                own[k].sent++;
            }
        }
        if is_client && !neg_sent {
            neg_sent = webrtc::dc_send(d, a, 100, "on the pre-negotiated channel", true, now2) == 0;
        }
        // Events.
        loop {
            var m: u8[>..] = [];
            let ev, id, is_string = webrtc::dc_read(d, a, m);
            if ev == webrtc::DC_EVENT_NONE { break; }
            var k: i64 = -1;
            for j in 3 { if own[j].id == id { k = j; } }
            if ev == webrtc::DC_EVENT_CHANNEL {
                let x = webrtc::dc_find(d, id);
                print("goose: accepted '", d.chans[x].label, "' (protocol '", d.chans[x].protocol, "') type ",
                      d.chans[x].channel_type, " reliability ", d.chans[x].reliability, " on stream ", id);
                peer_opened++;
            } else if ev == webrtc::DC_EVENT_CLOSE {
                if k >= 0 {
                    own[k].closed = true;
                    print("goose: ", own[k].label, ": every echo back, closed");
                } else if id != 100 {
                    peer_closed++;
                }
            } else if ev == webrtc::DC_EVENT_MESSAGE {
                if id == 100 {
                    if is_client { neg_ok = m == "on the pre-negotiated channel" && is_string; if !neg_ok { fail("the negotiated echo"); } print("goose: negotiated: echo back"); }
                    else { let r = webrtc::dc_send(d, a, 100, m, is_string, now2); }
                } else if k >= 0 {
                    // An echo of ours: which message, and in order if
                    // ordered (after the last one, where some may be lost).
                    let lenient = loss > 0 && k == 2;
                    var which: i64 = -1;
                    for i in N_MSG {
                        let place = if lenient { i > own[k].last } else { !own[k].ordered || i == own[k].echoed };
                        if which < 0 && !own[k].seen[i] && place && m == message(i) && is_string == (i % 2 == 0) { which = i; }
                    }
                    if which < 0 { fail("an echo wrong or out of order"); }
                    own[k].seen[which] = true;
                    own[k].echoed++;
                    own[k].last = which;
                    own[k].last_at = now2;
                } else {
                    // The peer's channel: echoed, through the backlog if the queue is full.
                    echoed_n++;
                    var r = webrtc::SCTP_ERR_FULL;
                    if backlog.len == 0 { r = webrtc::dc_send(d, a, id, m, is_string, now2); }
                    if r == webrtc::SCTP_ERR_FULL {
                        backlog.push(Pend { id: id, text: is_string, off: arena.len, len: m.len });
                        arena.append(m);
                    }
                }
            }
        }
        for k in 3 {
            // Over loss the partially reliable channel waits 10 s for what
            // may never come.
            if own[k].sent < N_MSG || webrtc::dc_buffered_amount(d, a, own[k].id) > 0 { own[k].last_at = now2; }
            let gave_up = loss > 0 && k == 2 && now2 - own[k].last_at > 10000000;
            if (own[k].echoed == N_MSG || gave_up) && !own[k].closing {
                if k == 2 && loss > 0 { print("goose: ", own[k].echoed, " of ", N_MSG, " echoes back on the partially reliable channel"); }
                own[k].closing = true;
                webrtc::dc_close(d, a, own[k].id);
            }
        }
        let done = own[0].closed && own[1].closed && own[2].closed && neg_ok && peer_opened == 3 && peer_closed == 3;
        if done && is_client && !shut {
            shut = true;
            print("goose: echoed ", echoed_n, " messages on pion's 3 channels, then pion closed them");
            webrtc::sctp_shutdown(a, now2);
        }
        if done && !is_client && !shut {
            shut = true;
            print("goose: echoed ", echoed_n, " messages on pion's 3 channels, then pion closed them");
        }
    }
    // The server's part may end with pion's shutdown before the last
    // stream reset is through (pion's shutdown does not wait for its
    // RE-CONFIG): every check made, the channels closing, is enough then.
    let end, why = webrtc::sctp_close_error(a);
    let checked = own[0].closing && own[1].closing && own[2].closing && neg_ok && peer_opened == 3;
    if end != webrtc::SCTP_END_SHUTDOWN || !(shut || (!is_client && checked)) { print("goose: ended ", end, " ", why); fail("the end"); }
    print("goose: association shut down (", a.tx_packets, " packets sent, ", a.rx_packets, " received, ", a.retransmits,
          " retransmitted, ", a.fast_retransmits, " fast, ", a.t3_expiries, " T3 expiries, ", a.fwd_sent, " FORWARD TSNs)");
    print("goose: ok");
    net::close(fd);
}
