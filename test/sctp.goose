// Two SCTP associations in one program, packets passed between them in
// memory with a simulated clock: CRC32c's vectors; the handshake from one
// side and from both at once, and with its packets lost; messages both
// ways, small, fragmented and as large as allowed; then a channel that
// drops, reorders and duplicates packets, where retransmission (T3 and
// fast) must still deliver every message, in order on an ordered stream;
// partial reliability with FORWARD TSN; a stream reset; the graceful
// shutdown, an abort, a peer that went away, heartbeats.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v0.9.8";
import net from "SorinS/goose-net@v0.9.8";
import webrtc.sctp;

var checks = 0;

fn check(ok: bool, what: const u8[:]) {
    checks++;
    if !ok {
        print("FAIL ", what);
        exit(1);
    }
}

// A deterministic generator, for the channel.
var seed: u64 = 7;
fn rnd(n: i64) -> i64 {
    seed = seed * 6364136223846793005 + 1442695040888963407;
    return ((seed >> 33) % n as! u64) as! i64;
}

// The channel: percentages of packets dropped and duplicated, and of
// rounds in which what is in flight is shuffled.
struct Wire {
    loss: i64, dup: i64, reorder: i64,
    ab: u8[..1500][64], n_ab: i64,
    ba: u8[..1500][64], n_ba: i64,
    cut: bool,                 // nothing gets through
}

fn wire(loss: i64, dup: i64, reorder: i64) -> Wire {
    Wire { loss: loss, dup: dup, reorder: reorder, ab: [[]; 64], n_ab: 0, ba: [[]; 64], n_ba: 0, cut: false }
}

fn carry(w: Wire&, to_b: bool, p: const u8[:]) {
    if w.cut || rnd(100) < w.loss { return; }
    var copies = 1;
    if rnd(100) < w.dup { copies = 2; }
    for c in copies {
        if to_b && w.n_ab < 64 { w.ab[w.n_ab].clear(); w.ab[w.n_ab].append(p); w.n_ab++; }
        if !to_b && w.n_ba < 64 { w.ba[w.n_ba].clear(); w.ba[w.n_ba].append(p); w.n_ba++; }
    }
}

fn shuffle(q: u8[..1500][64]&, n: i64) {
    for i in n {
        let j = rnd(n);
        if i != j { let t = q[i]; q[i] = q[j]; q[j] = t; }
    }
}

fn fire(x: webrtc::SctpAssociation&, now: i64) {
    let t = webrtc::sctp_next_timeout(x);
    if t != 0 && t <= now { webrtc::sctp_on_timeout(x, now); }
}

// Runs both ends until F says so, or until `until`: packets go across
// (maybe dropped, duplicated, reordered), a millisecond each way; with
// nothing in flight the clock jumps to the next timer.
fn run<F>(a: webrtc::SctpAssociation&, b: webrtc::SctpAssociation&, w: Wire&, now: i64&, until: i64) -> bool {
    for step in 200000 {
        if F(a, b) { return true; }
        if now >= until { return false; }
        for k in 64 {
            let p = webrtc::sctp_poll(a, now);
            if p.len == 0 { break; }
            check(p.len <= a.cfg.mtu, "a packet within the MTU");
            carry(w, true, p);
        }
        for k in 64 {
            let p = webrtc::sctp_poll(b, now);
            if p.len == 0 { break; }
            check(p.len <= b.cfg.mtu, "a packet within the MTU");
            carry(w, false, p);
        }
        if w.n_ab == 0 && w.n_ba == 0 {
            if F(a, b) { return true; }
            var t = webrtc::sctp_next_timeout(a);
            t = webrtc::sctp_earlier(t, webrtc::sctp_next_timeout(b));
            if t == 0 || t > until { now = until; return F(a, b); }
            if t > now { now = t; }
            fire(a, now);
            fire(b, now);
            continue;
        }
        now += 1000;
        if rnd(100) < w.reorder {
            shuffle(w.ab, w.n_ab);
            shuffle(w.ba, w.n_ba);
        }
        for k in w.n_ab { webrtc::sctp_recv(b, w.ab[k], now); }
        w.n_ab = 0;
        for k in w.n_ba { webrtc::sctp_recv(a, w.ba[k], now); }
        w.n_ba = 0;
        fire(a, now);
        fire(b, now);
    }
    return F(a, b);
}

fn both_up(a: const webrtc::SctpAssociation&, b: const webrtc::SctpAssociation&) -> bool {
    webrtc::sctp_established(a) && webrtc::sctp_established(b)
}
fn both_closed(a: const webrtc::SctpAssociation&, b: const webrtc::SctpAssociation&) -> bool {
    webrtc::sctp_closed(a) && webrtc::sctp_closed(b)
}
// Everything either sent is acknowledged, and nothing waits to go.
fn quiet(a: const webrtc::SctpAssociation&, b: const webrtc::SctpAssociation&) -> bool {
    a.out_n == 0 && b.out_n == 0 && !a.send_fwd && !b.send_fwd
}

// Message i of a test: its bytes follow from i.
fn message(i: i64, n: i64) -> u8[>..] {
    var m: u8[>..] = [];
    for j in n { m.push(((i * 7 + j * 13) % 251) as! u8); }
    return m;
}

fn msg_ok(m: const u8[:], i: i64) -> bool {
    for j in m.len { if m[j] != ((i * 7 + j * 13) % 251) as! u8 { return false; } }
    return true;
}

// Reads every message b has, each to F (stream, PPID, bytes); how many.
fn drain<F>(b: webrtc::SctpAssociation&) -> i64 {
    var n = 0;
    loop {
        var m: u8[>..] = [];
        let sid, ppid = webrtc::sctp_read(b, m);
        if sid < 0 { break; }
        F(sid, ppid, m);
        n++;
    }
    return n;
}

let NOW0: i64 = 1000000000;

fn test_crc() {
    check(webrtc::sctp_crc32c("123456789") == 0xe3069283, "CRC32c of 123456789");
    // RFC 3720 B.4.
    let z: u8[32] = [0; 32];
    check(webrtc::sctp_crc32c(z) == 0x8a9136aa, "CRC32c of 32 zeros");
    let f: u8[32] = [0xff; 32];
    check(webrtc::sctp_crc32c(f) == 0x62a8ab43, "CRC32c of 32 0xff");
    var up: u8[32] = [0; 32];
    for i in 32 { up[i] = i as! u8; }
    check(webrtc::sctp_crc32c(up) == 0x46dd794e, "CRC32c of 0..31");
    var down: u8[32] = [0; 32];
    for i in 32 { down[i] = (31 - i) as! u8; }
    check(webrtc::sctp_crc32c(down) == 0x113fdb5c, "CRC32c of 31..0");
    print("crc32c: ok");
}

fn test_handshake() {
    var now = NOW0;
    let cfg = webrtc::sctp_config();
    var w = wire(0, 0, 0);
    {
        var a = webrtc::sctp_client(cfg, now);
        var b = webrtc::sctp_server(cfg, now);
        check(webrtc::sctp_state_name(a) == "cookie-wait" && webrtc::sctp_state_name(b) == "listening", "the states before");
        check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "the handshake, client and server");
        print("handshake: ", a.tx_packets, " packets from the client, ", b.tx_packets, " from the server");
        var p = webrtc::sctp_poll(a, now);
        check(p.len == 0, "nothing to send when idle");
        // A packet whose checksum is wrong is dropped.
        check(webrtc::sctp_send(a, 0, webrtc::SCTP_PPID_STRING, "x", false, 0, 0, now) == webrtc::SCTP_OK, "a message");
        p = webrtc::sctp_poll(a, now);
        p[20] ^= 1;
        let before = b.rx_packets;
        webrtc::sctp_recv(b, p, now);
        check(b.rx_packets == before && !webrtc::sctp_readable(b), "a bad checksum dropped");
    }
    {
        // Both start, as WebRTC's peers do: the INITs cross.
        var a = webrtc::sctp_client(cfg, now);
        var b = webrtc::sctp_client(cfg, now);
        check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "the handshake, both starting");
        check(a.peer_vtag == b.my_vtag && b.peer_vtag == a.my_vtag, "the tags agree");
        check(webrtc::sctp_send(a, 1, webrtc::SCTP_PPID_STRING, "after a crossed handshake", false, 0, 0, now) == 0, "send");
        var got: u8[>..] = [];
        check(run(a, b, w, now, now + 1000000) { x, y => webrtc::sctp_readable(y) }, "a message after it");
        let sid, ppid = webrtc::sctp_read(b, got);
        check(sid == 1 && ppid == webrtc::SCTP_PPID_STRING && got == "after a crossed handshake", "its contents");
        print("simultaneous open: ok");
    }
    {
        // The handshake's packets lost: T1-init and T1-cookie send them again.
        var a = webrtc::sctp_client(cfg, now);
        var b = webrtc::sctp_server(cfg, now);
        var lossy = wire(30, 0, 0);
        check(run(a, b, lossy, now, now + 600000000) { x, y => both_up(x, y) }, "the handshake over a lossy channel");
        print("handshake with loss: ok");
    }
    {
        // Nobody answers: the INIT goes Max.Init.Retransmits times more.
        var a = webrtc::sctp_client(cfg, now);
        var b = webrtc::sctp_server(cfg, now);
        var dead = wire(0, 0, 0);
        dead.cut = true;
        check(run(a, b, dead, now, now + 1000000000) { x, y => webrtc::sctp_closed(x) }, "giving up on INIT");
        let end, why = webrtc::sctp_close_error(a);
        check(end == webrtc::SCTP_END_TIMEOUT && a.tx_packets == 9, "after 1 + 8 INITs");
        print("no answer: ", why, " after ", a.tx_packets, " INITs");
    }
}

fn test_messages() {
    var now = NOW0;
    let cfg = webrtc::sctp_config();
    var w = wire(0, 0, 0);
    var a = webrtc::sctp_client(cfg, now);
    var b = webrtc::sctp_server(cfg, now);
    // Queued before the association is up: it goes once it is.
    check(webrtc::sctp_send(a, 2, webrtc::SCTP_PPID_BINARY, message(0, 10), false, 0, 0, now) == 0, "queued early");
    check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
    // Sizes around a chunk's payload, and large ones.
    let mp = a.max_payload;
    let sizes: i64[8] = [1, 100, mp - 1, mp, mp + 1, 3 * mp, 102400, 262144];
    for i in 8 { check(webrtc::sctp_send(a, 2, webrtc::SCTP_PPID_BINARY, message(i + 1, sizes[i]), false, 0, 0, now) == 0, "send"); }
    check(webrtc::sctp_send(a, 2, webrtc::SCTP_PPID_BINARY, message(0, 262145), false, 0, 0, now) == webrtc::SCTP_ERR_TOO_BIG, "too big");
    check(webrtc::sctp_send(a, 2, webrtc::SCTP_PPID_BINARY, "", false, 0, 0, now) == webrtc::SCTP_ERR_EMPTY, "empty");
    var total = 10;
    for i in 8 { total += sizes[i]; }
    check(webrtc::sctp_buffered_amount(a, 2) == total && webrtc::sctp_buffered_amount(a, 3) == 0, "the buffered amount");
    var next = 0;
    var all_ok = true;
    var got_n = 0;
    let r9 = run(a, b, w, now, now + 20000000) { x, y =>
        got_n += drain(y) { sid, ppid, m =>
            if sid != 2 || ppid != webrtc::SCTP_PPID_BINARY || !msg_ok(m, next) { all_ok = false; }
            if next > 0 && m.len != sizes[next - 1] { all_ok = false; }
            next++;
        };
        got_n == 9 && quiet(x, y)
    };
    check(r9, "nine messages across");
    check(all_ok, "in order, whole");
    check(webrtc::sctp_buffered_amount(a, 2) == 0, "nothing buffered once acknowledged");
    // The other way, on several streams, ordered and unordered.
    for i in 30 {
        let unordered = i % 3 == 0;
        check(webrtc::sctp_send(b, i % 5, webrtc::SCTP_PPID_STRING, message(i, 50 + i * 40), unordered, 0, 0, now) == 0, "send back");
    }
    var per: i64[5] = [-1; 5];
    var order_ok = true;
    var back = 0;
    check(run(a, b, w, now, now + 20000000) { x, y =>
        back += drain(x) { sid, ppid, m =>
            // Message i went on stream i % 5 with 50 + 40 i bytes.
            let i = (m.len - 50) / 40;
            if i % 5 != sid || !msg_ok(m, i) { order_ok = false; }
            if i % 3 != 0 {
                if i < per[sid] { order_ok = false; }
                per[sid] = i;
            }
        };
        back == 30 && quiet(x, y)
    }, "thirty messages back");
    check(order_ok, "each stream's ordered messages in order");
    print("messages: ", got_n, " and ", back, " across, up to 256 KiB; ", a.retransmits + b.retransmits, " retransmitted");
}

fn test_lossy() {
    var now = NOW0;
    let cfg = webrtc::sctp_config();
    var w = wire(0, 0, 0);
    var a = webrtc::sctp_client(cfg, now);
    var b = webrtc::sctp_client(cfg, now);
    check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
    w = wire(10, 5, 30);
    let n = 200;
    var sent = 0;
    var next = -1;
    var bad = false;
    var got_un = 0;
    var seen: bool[200] = [false; 200];
    let ok = run(a, b, w, now, now + 900000000) { x, y =>
        // The queue kept fed: ordered on stream 1, every fourth unordered on 3.
        while sent < n {
            let un = sent % 4 == 0;
            let size = 20 + (sent * 997) % 5000;
            if webrtc::sctp_send(x, if un { 3 } else { 1 }, webrtc::SCTP_PPID_BINARY, message(sent, size), un, 0, 0, now) != 0 { break; }
            sent++;
        }
        let r = drain(y) { sid, ppid, m =>
            var i = -1;
            for j in n { if i < 0 && 20 + (j * 997) % 5000 == m.len && msg_ok(m, j) { i = j; } }
            if i < 0 || seen[i] { bad = true; }
            else {
                seen[i] = true;
                if sid == 1 {
                    if i < next { bad = true; }
                    next = i;
                } else { got_un++; }
            }
        };
        var all = true;
        for j in n { if !seen[j] { all = false; } }
        all && quiet(x, y)
    };
    check(ok && !bad, "all 200 messages over loss, duplication and reordering, the ordered ones in order");
    check(a.retransmits > 0 && a.t3_expiries + a.fast_retransmits > 0, "retransmissions");
    check(a.fast_retransmits > 0, "fast retransmits");
    print("lossy: 200 messages, ", got_un, " of them unordered; retransmissions, fast ones too");
}

fn test_partial() {
    var now = NOW0;
    let cfg = webrtc::sctp_config();
    var w = wire(0, 0, 0);
    var a = webrtc::sctp_client(cfg, now);
    var b = webrtc::sctp_server(cfg, now);
    check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
    check(a.peer_fwd && b.peer_fwd, "FORWARD TSN negotiated");
    // No retransmission at all, over a lossy channel: what is lost is
    // abandoned and skipped; the rest arrives, the ordered ones in order.
    w = wire(20, 0, 20);
    let n = 100;
    for i in n {
        check(webrtc::sctp_send(a, 4, webrtc::SCTP_PPID_BINARY, message(i, 100 + 30 * i), i % 2 == 0, webrtc::SCTP_REL_REXMIT, 0,
                                now) == 0, "send");
    }
    var got = 0;
    var bad = false;
    var last = -1;
    let ok = run(a, b, w, now, now + 600000000) { x, y =>
        got += drain(y) { sid, ppid, m =>
            let i = (m.len - 100) / 30;
            if !msg_ok(m, i) { bad = true; }
            if i % 2 == 1 {
                if i <= last { bad = true; }
                last = i;
            }
        };
        quiet(x, y)
    };
    check(ok && !bad, "partially reliable messages: the rest in order");
    check(got < n && got > 0 && a.abandoned > 0 && a.fwd_sent > 0 && a.retransmits == 0, "some lost, skipped with FORWARD TSN");
    // The ordered stream goes on after the skipped messages.
    w = wire(0, 0, 0);
    check(webrtc::sctp_send(a, 4, webrtc::SCTP_PPID_STRING, "after", false, 0, 0, now) == 0, "send");
    var after = false;
    check(run(a, b, w, now, now + 10000000) { x, y =>
        let r = drain(y) { sid, ppid, m => if m == "after" { after = true; } };
        after
    }, "the stream after the skipped messages");
    // A timed message that cannot get through dies after its lifetime.
    w.cut = true;
    check(webrtc::sctp_send(a, 5, webrtc::SCTP_PPID_STRING, "timed out", false, webrtc::SCTP_REL_TIMED, 500, now) == 0, "send");
    check(!run(a, b, w, now, now + 3000000) { x, y => false }, "a while cut off");
    w.cut = false;
    check(webrtc::sctp_send(a, 5, webrtc::SCTP_PPID_STRING, "on time", false, webrtc::SCTP_REL_TIMED, 60000, now) == 0, "send");
    var texts: u8[>..] = [];
    check(run(a, b, w, now, now + 30000000) { x, y =>
        let r = drain(y) { sid, ppid, m => texts.append(m); texts.push(';'); };
        quiet(x, y) && texts.len > 0
    }, "a timed message after a dead one");
    check(texts == "on time;", "the dead one skipped");
    print("partial reliability: ", got, " of ", n, " without retransmissions, the rest skipped; a lifetime honoured");
}

fn test_reset() {
    var now = NOW0;
    let cfg = webrtc::sctp_config();
    var w = wire(0, 0, 0);
    var a = webrtc::sctp_client(cfg, now);
    var b = webrtc::sctp_client(cfg, now);
    check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
    for i in 3 { check(webrtc::sctp_send(a, 6, webrtc::SCTP_PPID_STRING, message(i, 3000), false, 0, 0, now) == 0, "send"); }
    check(webrtc::sctp_send(b, 6, webrtc::SCTP_PPID_STRING, "from b", false, 0, 0, now) == 0, "send");
    check(webrtc::sctp_reset_stream(a, 6), "reset asked for");
    check(webrtc::sctp_send(a, 6, webrtc::SCTP_PPID_STRING, "no more", false, 0, 0, now) == webrtc::SCTP_ERR_STREAM, "no sending after");
    var got_b = 0;
    var got_a = 0;
    var reset_b: i64 = -1;
    var reset_a: i64 = -1;
    check(run(a, b, w, now, now + 10000000) { x, y =>
        got_b += drain(y) { sid, ppid, m => };
        got_a += drain(x) { sid, ppid, m => };
        if reset_b < 0 { reset_b = webrtc::sctp_take_reset(y); }
        if reset_a < 0 { reset_a = webrtc::sctp_take_reset(x); }
        reset_a >= 0 && reset_b >= 0 && webrtc::sctp_stream_reset_done(x, 6) && webrtc::sctp_stream_reset_done(y, 6)
    }, "both directions reset");
    check(got_b == 3 && got_a == 1 && reset_a == 6 && reset_b == 6, "the data before the reset, then the reset");
    // The stream is used again, its sequence numbers from 0.
    check(webrtc::sctp_open_stream(a, 6) && webrtc::sctp_open_stream(b, 6), "opened again");
    check(webrtc::sctp_send(a, 6, webrtc::SCTP_PPID_STRING, "again", false, 0, 0, now) == 0, "send again");
    var again = false;
    check(run(a, b, w, now, now + 10000000) { x, y =>
        let r = drain(y) { sid, ppid, m => if sid == 6 && m == "again" { again = true; } };
        again
    }, "a message on the stream reopened");
    print("stream reset: both directions, then the stream used again");
}

// A packet from scratch: the common header for the ports 5000, a tag, the
// chunks, the checksum.
fn packet(vtag: u32, chunks: const u8[:]) -> u8[>..] {
    var p: u8[>..] = [];
    webrtc::sctp_put_u16(p, 5000);
    webrtc::sctp_put_u16(p, 5000);
    webrtc::sctp_put_u32(p, vtag);
    webrtc::sctp_put_u32(p, 0);
    p.append(chunks);
    webrtc::sctp_seal(p);
    return p;
}

// The parameter of type t in an INIT or INIT ACK packet: its value's
// offset and length, or -1.
fn find_param(p: const u8[:], t: i64) -> i64, i64 {
    var at = 12 + 20;
    while at + 4 <= p.len {
        let n = webrtc::sctp_u16(p, at + 2);
        if n < 4 { break; }
        if webrtc::sctp_u16(p, at) == t { return at + 4, n - 4; }
        at += webrtc::sctp_pad4(n);
    }
    return -1, 0;
}

// The chunk types in a packet, as text.
fn chunk_types(p: const u8[:]) -> u8[>..] {
    var s: u8[>..] = [];
    var at = 12;
    while at + 4 <= p.len {
        if s.len > 0 { s.push(' '); }
        ::format(s, p[at]);
        let n = webrtc::sctp_u16(p, at + 2);
        if n < 4 { break; }
        at += webrtc::sctp_pad4(n);
    }
    return s;
}

// A RE-CONFIG chunk with an Outgoing SSN Reset Request for one stream.
fn reset_request(seq: u32, last: u32, sid: i64) -> u8[>..] {
    var c: u8[>..] = [];
    let k = webrtc::sctp_chunk_begin(c, 130, 0);
    let q = webrtc::sctp_param_begin(c, 13);
    webrtc::sctp_put_u32(c, seq);
    webrtc::sctp_put_u32(c, 0);
    webrtc::sctp_put_u32(c, last);
    webrtc::sctp_put_u16(c, sid);
    webrtc::sctp_close_tlv(c, q);
    webrtc::sctp_close_tlv(c, k);
    return c;
}

fn test_wire() {
    var now = NOW0;
    let cfg = webrtc::sctp_config();
    var a = webrtc::sctp_client(cfg, now);
    var b = webrtc::sctp_server(cfg, now);
    // The INIT: ports, tag 0, the chunk alone, what we support.
    let init = webrtc::sctp_poll(a, now);
    check(webrtc::sctp_u16(init, 0) == 5000 && webrtc::sctp_u16(init, 2) == 5000 && webrtc::sctp_u32(init, 4) == 0, "INIT header");
    check(chunk_types(init) == "1" && webrtc::sctp_u32(init, 16) == a.my_vtag, "INIT alone, with our tag");
    check(webrtc::sctp_u32(init, 20) == cfg.max_receive_buffer && webrtc::sctp_u16(init, 24) == 65535 && webrtc::sctp_u16(init, 26) == 65535,
          "a_rwnd and streams");
    let xa, xn = find_param(init, 0x8008);
    check(xa > 0 && xn == 2 && init[xa] == 0x82 && init[xa + 1] == 0xc0, "Supported Extensions: RE-CONFIG, FORWARD TSN");
    let fa, fn_ = find_param(init, 0xc000);
    check(fa > 0 && fn_ == 0, "Forward-TSN-Supported");
    check(webrtc::sctp_checksum_ok(init) && init.len % 4 == 0, "checksum, padding");
    // The INIT ACK: the INIT's tag on it, a cookie.
    webrtc::sctp_recv(b, init, now);
    let ia = webrtc::sctp_poll(b, now);
    check(chunk_types(ia) == "2" && webrtc::sctp_u32(ia, 4) == a.my_vtag, "INIT ACK to the INIT's tag");
    check(webrtc::sctp_state_name(b) == "listening", "nothing kept until the cookie comes back");
    let ca, cn = find_param(ia, 7);
    check(ca > 0 && cn == 66, "a 66-byte cookie");
    let vtag_b = webrtc::sctp_u32(ia, 16);
    var cookie: u8[>..] = [];
    cookie.append(ia[ca..ca + cn]);
    // A COOKIE ECHO with a byte of the cookie changed: ignored.
    var echo: u8[>..] = [];
    let c = webrtc::sctp_chunk_begin(echo, 10, 0);
    echo.append(cookie);
    webrtc::sctp_close_tlv(echo, c);
    var forged = copy(echo);
    forged[10] ^= 0x40;
    webrtc::sctp_recv(b, packet(vtag_b, forged), now);
    check(webrtc::sctp_state_name(b) == "listening" && webrtc::sctp_poll(b, now).len == 0, "a forged cookie ignored");
    // The same with the wrong packet tag: dropped.
    webrtc::sctp_recv(b, packet(vtag_b ^ 1, echo), now);
    check(webrtc::sctp_state_name(b) == "listening", "a wrong tag dropped");
    // Stale, past Valid.Cookie.Life: an ERROR with Stale Cookie.
    webrtc::sctp_recv(b, packet(vtag_b, echo), now + 61000000);
    let err = webrtc::sctp_poll(b, now + 61000000);
    check(webrtc::sctp_state_name(b) == "listening" && chunk_types(err) == "9" && webrtc::sctp_u16(err, 16) == 3, "a stale cookie");
    // In time: the association, and a COOKIE ACK.
    webrtc::sctp_recv(b, packet(vtag_b, echo), now + 1000);
    check(webrtc::sctp_established(b), "established from the cookie");
    let cack = webrtc::sctp_poll(b, now + 1000);
    check(chunk_types(cack) == "11" && webrtc::sctp_u32(cack, 4) == a.my_vtag, "COOKIE ACK");
    // A chunk type not known, whose top bits ask for a report: an ERROR
    // with Unrecognized Chunk Type. One with bits 10 is skipped quietly
    // and what follows it is taken.
    var odd: u8[>..] = [];
    let o = webrtc::sctp_chunk_begin(odd, 0x7f, 0);
    odd.append("abc");
    webrtc::sctp_close_tlv(odd, o);
    webrtc::sctp_recv(b, packet(vtag_b, odd), now + 2000);
    let rep = webrtc::sctp_poll(b, now + 2000);
    check(chunk_types(rep) == "9" && webrtc::sctp_u16(rep, 16) == 6 && rep[20] == 0x7f, "an unknown chunk reported");
    var skip: u8[>..] = [];
    let s1 = webrtc::sctp_chunk_begin(skip, 0xbf, 0);
    skip.append("xyz!");
    webrtc::sctp_close_tlv(skip, s1);
    let s2 = webrtc::sctp_chunk_begin(skip, 4, 0);          // a HEARTBEAT after it
    let q = webrtc::sctp_param_begin(skip, 1);
    skip.append("ping");
    webrtc::sctp_close_tlv(skip, q);
    webrtc::sctp_close_tlv(skip, s2);
    webrtc::sctp_recv(b, packet(vtag_b, skip), now + 3000);
    let hb = webrtc::sctp_poll(b, now + 3000);
    check(chunk_types(hb) == "5" && hb[20] == 'p', "skipped, and the HEARTBEAT after it answered");
    // DATA: the SACK's fields, a gap block, a duplicate.
    var d: u8[>..] = [];
    let tsn0 = webrtc::sctp_u32(init, 28);
    for t in [0, 2, 2] {
        let k = webrtc::sctp_chunk_begin(d, 0, 3);
        webrtc::sctp_put_u32(d, tsn0 + t as! u32);
        webrtc::sctp_put_u16(d, 1);
        webrtc::sctp_put_u16(d, t);
        webrtc::sctp_put_u32(d, 51);
        d.append("data");
        webrtc::sctp_close_tlv(d, k);
    }
    webrtc::sctp_recv(b, packet(vtag_b, d), now + 4000);
    let sack = webrtc::sctp_poll(b, now + 4000);
    check(chunk_types(sack) == "3", "a SACK at once for a gap");
    check(webrtc::sctp_u32(sack, 16) == tsn0 && webrtc::sctp_u16(sack, 24) == 1 && webrtc::sctp_u16(sack, 26) == 1,
          "cumulative TSN, one gap block, one duplicate");
    check(webrtc::sctp_u16(sack, 28) == 2 && webrtc::sctp_u16(sack, 30) == 2 && webrtc::sctp_u32(sack, 32) == tsn0 + 2,
          "the gap block and the duplicate");
    var m: u8[>..] = [];
    let sid, ppid = webrtc::sctp_read(b, m);
    check(sid == 1 && ppid == 51 && m == "data" && !webrtc::sctp_readable(b), "the first in order; the third waits");
    // Two reset requests, as pion sends them, the first waiting for TSN
    // tsn0 + 1: both answered "in progress" (6), both performed once it
    // comes, in order; the first asked again is then "performed" (1).
    webrtc::sctp_recv(b, packet(vtag_b, reset_request(tsn0, tsn0 + 1, 1)), now + 4100);
    webrtc::sctp_recv(b, packet(vtag_b, reset_request(tsn0 + 1, tsn0, 2)), now + 4200);
    let r1 = webrtc::sctp_poll(b, now + 4200);
    check(chunk_types(r1) == "130" && webrtc::sctp_u32(r1, 20) == tsn0 && webrtc::sctp_u32(r1, 24) == 6, "in progress");
    let r2 = webrtc::sctp_poll(b, now + 4200);
    check(chunk_types(r2) == "130" && webrtc::sctp_u32(r2, 20) == tsn0 + 1 && webrtc::sctp_u32(r2, 24) == 6, "in progress behind it");
    check(webrtc::sctp_take_reset(b) == -1, "nothing reset yet");
    // One ahead of a request not seen: no answer, nothing done.
    webrtc::sctp_recv(b, packet(vtag_b, reset_request(tsn0 + 3, tsn0, 3)), now + 4250);
    check(webrtc::sctp_poll(b, now + 4250).len == 0 && webrtc::sctp_take_reset(b) == -1, "a request ahead dropped");
    var d1: u8[>..] = [];
    let k1 = webrtc::sctp_chunk_begin(d1, 0, 3);
    webrtc::sctp_put_u32(d1, tsn0 + 1);
    webrtc::sctp_put_u16(d1, 1);
    webrtc::sctp_put_u16(d1, 1);
    webrtc::sctp_put_u32(d1, 51);
    d1.append("more");
    webrtc::sctp_close_tlv(d1, k1);
    webrtc::sctp_recv(b, packet(vtag_b, d1), now + 4300);
    check(webrtc::sctp_take_reset(b) == 1 && webrtc::sctp_take_reset(b) == 2, "both performed, in order");
    webrtc::sctp_recv(b, packet(vtag_b, reset_request(tsn0, tsn0 + 1, 1)), now + 4400);
    var resp: u8[>..] = [];
    loop {
        let q2 = webrtc::sctp_poll(b, now + 4400);
        if q2.len == 0 { break; }
        if q2[12] == 130 && webrtc::sctp_u16(q2, 16) == 16 && webrtc::sctp_u32(q2, 20) == tsn0 { resp.clear(); resp.append(q2); }
    }
    check(resp.len > 0 && webrtc::sctp_u32(resp, 24) == 1, "asked again: performed");
    // A DATA chunk without data: ABORT with No User Data.
    var e: u8[>..] = [];
    let k = webrtc::sctp_chunk_begin(e, 0, 3);
    webrtc::sctp_put_u32(e, tsn0 + 3);
    webrtc::sctp_put_u16(e, 1);
    webrtc::sctp_put_u16(e, 1);
    webrtc::sctp_put_u32(e, 51);
    webrtc::sctp_close_tlv(e, k);
    webrtc::sctp_recv(b, packet(vtag_b, e), now + 5000);
    let ab = webrtc::sctp_poll(b, now + 5000);
    check(webrtc::sctp_closed(b) && chunk_types(ab) == "6" && webrtc::sctp_u16(ab, 16) == 9, "ABORT, No User Data");
    print("wire: INIT, INIT ACK, cookies forged, stale and good, unknown chunks, SACK fields, reset requests, ABORT");
}

// The peer reads nothing for a while: its window closes, the sender stops
// (and its queue fills), then everything flows once it reads.
fn test_window() {
    var now = NOW0;
    var cfg = webrtc::sctp_config();
    cfg.max_receive_buffer = 100000;
    var w = wire(0, 0, 0);
    var a = webrtc::sctp_client(cfg, now);
    var b = webrtc::sctp_server(cfg, now);
    check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
    var sent = 0;
    while webrtc::sctp_send(a, 1, webrtc::SCTP_PPID_BINARY, message(sent, 20000), false, 0, 0, now) == 0 { sent++; }
    check(sent == 52, "the send queue full at 1 MiB");
    check(!run(a, b, w, now, now + 600000000) { x, y => false }, "ten minutes, nobody reading");
    check(b.held <= 100000 + 2 * a.max_payload && a.out_n > 0 && webrtc::sctp_established(a), "the window shut, the sender waiting, the association up");
    let held = b.held;
    var got = 0;
    var bad = false;
    check(run(a, b, w, now, now + 120000000) { x, y =>
        let r = drain(y) { sid, ppid, m =>
            if !msg_ok(m, got) { bad = true; }
            got++;
        };
        while sent < 80 && webrtc::sctp_send(x, 1, webrtc::SCTP_PPID_BINARY, message(sent, 20000), false, 0, 0, now) == 0 { sent++; }
        got == 80 && quiet(x, y)
    }, "everything once the peer reads");
    check(!bad, "in order");
    print("window: the receiver held ", held / 1000, " KB unread for ten minutes and the sender waited; then 80 messages of 20 KB");
}

fn test_ending() {
    var now = NOW0;
    let cfg = webrtc::sctp_config();
    var w = wire(0, 0, 0);
    {
        var a = webrtc::sctp_client(cfg, now);
        var b = webrtc::sctp_server(cfg, now);
        check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
        check(webrtc::sctp_send(a, 0, webrtc::SCTP_PPID_BINARY, message(1, 50000), false, 0, 0, now) == 0, "send");
        webrtc::sctp_shutdown(a, now);
        check(webrtc::sctp_send(a, 0, webrtc::SCTP_PPID_BINARY, "late", false, 0, 0, now) == webrtc::SCTP_ERR_STATE, "none after shutdown");
        var got = 0;
        check(run(a, b, w, now, now + 10000000) { x, y =>
            got += drain(y) { sid, ppid, m => if !msg_ok(m, 1) { got = -100; } };
            both_closed(x, y)
        }, "the shutdown");
        let ea, wa = webrtc::sctp_close_error(a);
        let eb, wb = webrtc::sctp_close_error(b);
        check(got == 1 && ea == webrtc::SCTP_END_SHUTDOWN && eb == webrtc::SCTP_END_SHUTDOWN, "data first, then a clean end");
        print("shutdown: the queued data delivered, then both sides closed");
    }
    {
        // Again over a lossy channel: T2-shutdown sends again what is lost.
        var a = webrtc::sctp_client(cfg, now);
        var b = webrtc::sctp_server(cfg, now);
        check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
        var lossy = wire(40, 0, 0);
        webrtc::sctp_shutdown(b, now);
        for round in 5 {
            check(run(a, b, lossy, now, now + 600000000) { x, y => both_closed(x, y) }, "the shutdown with loss");
            let ea, wa = webrtc::sctp_close_error(a);
            let eb, wb = webrtc::sctp_close_error(b);
            check(ea == webrtc::SCTP_END_SHUTDOWN && eb == webrtc::SCTP_END_SHUTDOWN, "a clean end on both sides");
            a = webrtc::sctp_client(cfg, now);
            b = webrtc::sctp_server(cfg, now);
            check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
            if round % 2 == 0 { webrtc::sctp_shutdown(a, now); } else { webrtc::sctp_shutdown(b, now); }
        }
        print("shutdown with loss: five times, closed cleanly on both sides");
    }
    {
        var a = webrtc::sctp_client(cfg, now);
        var b = webrtc::sctp_server(cfg, now);
        check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
        webrtc::sctp_abort(b, "going away");
        check(run(a, b, w, now, now + 1000000) { x, y => both_closed(x, y) }, "the abort");
        let ea, wa = webrtc::sctp_close_error(a);
        check(ea == webrtc::SCTP_END_PEER_ABORT && wa == "going away", "the peer's reason");
        print("abort: ", wa);
    }
    {
        // The peer is gone: T3 runs out after Association.Max.Retrans.
        var c2 = cfg;
        c2.max_retrans = 4;
        var a = webrtc::sctp_client(c2, now);
        var b = webrtc::sctp_server(c2, now);
        check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
        w.cut = true;
        check(webrtc::sctp_send(a, 0, webrtc::SCTP_PPID_BINARY, "into the void", false, 0, 0, now) == 0, "send");
        check(run(a, b, w, now, now + 1000000000) { x, y => webrtc::sctp_closed(x) }, "giving up");
        let ea, wa = webrtc::sctp_close_error(a);
        check(ea == webrtc::SCTP_END_TIMEOUT && a.t3_expiries == 5, "after five timeouts");
        print("peer gone: ", wa);
    }
    {
        // Heartbeats on an idle association, answered.
        var a = webrtc::sctp_client(cfg, now);
        var b = webrtc::sctp_server(cfg, now);
        w.cut = false;
        check(run(a, b, w, now, now + 1000000) { x, y => both_up(x, y) }, "up");
        check(!run(a, b, w, now, now + 200000000) { x, y => false }, "idle for 200 s");
        check(webrtc::sctp_established(a) && webrtc::sctp_established(b) && a.has_rtt && b.has_rtt, "still up, heartbeats answered");
        print("heartbeats: an idle association kept");
    }
}

fn main() {
    test_crc();
    test_wire();
    test_handshake();
    test_messages();
    test_lossy();
    test_partial();
    test_reset();
    test_window();
    test_ending();
    print("sctp: ", checks, " checks");
}
