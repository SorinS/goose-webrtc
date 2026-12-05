// Data channels on two SCTP associations in one program, packets passed
// in memory with a simulated clock: DCEP's OPEN and ACK both ways, with
// the label, protocol, type and reliability arriving as sent; text and
// binary messages, empty ones, a large one; a message sent before the ACK;
// unordered and partially reliable channels over a lossy channel;
// pre-negotiated channels with no DCEP; closing by stream reset, from
// either side, and the id used again; the association's end closing all.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v0.9.8";
import net from "SorinS/goose-net@v0.9.8";
import webrtc.sctp;
import webrtc.datachannel;

var checks = 0;

fn check(ok: bool, what: const u8[:]) {
    checks++;
    if !ok {
        print("FAIL ", what);
        exit(1);
    }
}

var seed: u64 = 11;
fn rnd(n: i64) -> i64 {
    seed = seed * 6364136223846793005 + 1442695040888963407;
    return ((seed >> 33) % n as! u64) as! i64;
}

struct Wire {
    loss: i64, dup: i64, reorder: i64,
    ab: u8[..1500][64], n_ab: i64,
    ba: u8[..1500][64], n_ba: i64,
}

fn wire(loss: i64, dup: i64, reorder: i64) -> Wire {
    Wire { loss: loss, dup: dup, reorder: reorder, ab: [[]; 64], n_ab: 0, ba: [[]; 64], n_ba: 0 }
}

fn carry(w: Wire&, to_b: bool, p: const u8[:]) {
    if rnd(100) < w.loss { return; }
    let copies = if rnd(100) < w.dup { 2 } else { 1 };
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

// Both ends, until F says so or the time is up.
fn run<F>(a: webrtc::SctpAssociation&, b: webrtc::SctpAssociation&, w: Wire&, now: i64&, until: i64) -> bool {
    for step in 200000 {
        if F() { return true; }
        if now >= until { return false; }
        for k in 64 {
            let p = webrtc::sctp_poll(a, now);
            if p.len == 0 { break; }
            carry(w, true, p);
        }
        for k in 64 {
            let p = webrtc::sctp_poll(b, now);
            if p.len == 0 { break; }
            carry(w, false, p);
        }
        if w.n_ab == 0 && w.n_ba == 0 {
            if F() { return true; }
            let t = webrtc::sctp_earlier(webrtc::sctp_next_timeout(a), webrtc::sctp_next_timeout(b));
            if t == 0 || t > until { now = until; return F(); }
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
    return F();
}

// One side's view: its channels, and what dc_read gave, as text lines.
struct Side { log: u8[>..] }

fn event_name(ev: i64) -> const u8[:] {
    match ev {
        webrtc::DC_EVENT_MESSAGE => "message",
        webrtc::DC_EVENT_CHANNEL => "channel",
        webrtc::DC_EVENT_OPEN => "open",
        webrtc::DC_EVENT_CLOSE => "close",
        _ => "none",
    }
}

// Every event waiting on one side, logged; how many.
fn pump(d: webrtc::DataChannels&, a: webrtc::SctpAssociation&, log: u8[>..]&) -> i64 {
    var n = 0;
    loop {
        var m: u8[>..] = [];
        let ev, id, is_string = webrtc::dc_read(d, a, m);
        if ev == webrtc::DC_EVENT_NONE { break; }
        n++;
        ::format(log, event_name(ev), " ", id);
        if ev == webrtc::DC_EVENT_CHANNEL {
            let k = webrtc::dc_find(d, id);
            ::format(log, " '", d.chans[k].label, "' '", d.chans[k].protocol, "' type ", d.chans[k].channel_type,
                     " rel ", d.chans[k].reliability, " prio ", d.chans[k].priority);
        }
        if ev == webrtc::DC_EVENT_MESSAGE {
            if is_string { ::format(log, " text '", m, "'"); } else { ::format(log, " binary ", m.len); }
        }
        log.push('\n');
    }
    return n;
}

let NOW0: i64 = 1000000000;

fn main() {
    var now = NOW0;
    let cfg = webrtc::sctp_config();
    var w = wire(0, 0, 0);
    var a = webrtc::sctp_client(cfg, now);
    var b = webrtc::sctp_client(cfg, now);
    var da = webrtc::dc_new(true);        // the DTLS client: even ids
    var db = webrtc::dc_new(false);       // the server: odd ones
    var la: u8[>..] = [];
    var lb: u8[>..] = [];
    // A channel opened before the association is up, and a message on it
    // before the ACK: it goes ordered, after the OPEN.
    var c1 = webrtc::dc_config("chat");
    c1.protocol.append("text/plain");
    c1.priority = 256;
    let chat = webrtc::dc_open(da, a, c1, now);
    check(chat == 0 && webrtc::dc_state(da, chat) == webrtc::DC_CONNECTING, "the first even id, connecting");
    check(webrtc::dc_send(da, a, chat, "before the ack", true, now) == 0, "a message before the ACK");
    check(run(a, b, w, now, now + 5000000) {
        let x = pump(da, a, la);
        let y = pump(db, b, lb);
        webrtc::dc_state(da, chat) == webrtc::DC_OPEN && lb.len > 0
    }, "the channel open");
    print("a:\n", la, "b:\n", lb);
    la.clear();
    lb.clear();
    check(webrtc::dc_label(db, chat) == "chat" && webrtc::dc_protocol(db, chat) == "text/plain", "label and protocol");

    // Text, binary, empty ones and a large one, both ways.
    check(webrtc::dc_send(db, b, chat, "hello from b", true, now) == 0, "send");
    check(webrtc::dc_send(da, a, chat, "", true, now) == 0, "empty text");
    check(webrtc::dc_send(da, a, chat, "", false, now) == 0, "empty binary");
    var big: u8[>..] = [];
    for i in 150000 { big.push((i % 253) as! u8); }
    check(webrtc::dc_send(da, a, chat, big, false, now) == 0, "150 KB");
    check(webrtc::dc_buffered_amount(da, a, chat) > 150000, "buffered");
    var got_big = false;
    check(run(a, b, w, now, now + 20000000) {
        let x = pump(da, a, la);
        loop {
            var m: u8[>..] = [];
            let ev, id, is_string = webrtc::dc_read(db, b, m);
            if ev == webrtc::DC_EVENT_NONE { break; }
            if m.len == 150000 { got_big = m == big; ::format(lb, "message ", id, " binary 150000\n"); }
            else { ::format(lb, event_name(ev), " ", id, " ", if is_string { "text" } else { "binary" }, " '", m, "'\n"); }
        }
        got_big && la.len > 0 && webrtc::dc_buffered_amount(da, a, chat) == 0
    }, "messages both ways");
    check(got_big, "the large message whole");
    print("a:\n", la, "b:\n", lb);
    la.clear();
    lb.clear();

    // b opens channels of each kind; a gets them with their settings.
    var cu = webrtc::dc_config("unordered");
    cu.channel_type = webrtc::DC_RELIABLE_UNORDERED;
    var cr = webrtc::dc_config("rexmit");
    cr.channel_type = webrtc::DC_PARTIAL_RELIABLE_REXMIT_UNORDERED;
    cr.reliability = 0;
    var ct = webrtc::dc_config("timed");
    ct.channel_type = webrtc::DC_PARTIAL_RELIABLE_TIMED;
    ct.reliability = 300;
    let un = webrtc::dc_open(db, b, cu, now);
    let rx = webrtc::dc_open(db, b, cr, now);
    let tm = webrtc::dc_open(db, b, ct, now);
    check(un == 1 && rx == 3 && tm == 5, "odd ids");
    // Pre-negotiated, the same id on both sides, no DCEP.
    var cn = webrtc::dc_config("negotiated");
    cn.negotiated = true;
    cn.id = 42;
    check(webrtc::dc_open(da, a, cn, now) == 42 && webrtc::dc_open(db, b, cn, now) == 42, "pre-negotiated");
    check(webrtc::dc_state(da, 42) == webrtc::DC_OPEN, "open at once");
    check(webrtc::dc_send(da, a, 42, "no dcep", true, now) == 0, "send");
    check(run(a, b, w, now, now + 5000000) {
        let x = pump(da, a, la);
        let y = pump(db, b, lb);
        webrtc::dc_state(db, tm) == webrtc::DC_OPEN && webrtc::dc_state(db, rx) == webrtc::DC_OPEN && x + y == 0
            && webrtc::dc_state(db, un) == webrtc::DC_OPEN && lb.len > 0
    }, "three channels from b");
    print("a:\n", la, "b:\n", lb);
    la.clear();
    lb.clear();

    // Over loss: the unordered reliable channel gets everything, the
    // partially reliable one some, the ordered chat everything in order.
    w = wire(15, 3, 30);
    for i in 60 {
        var m: u8[>..] = [];
        ::format(m, "m", i);
        for j in 150 { m.push('.'); }
        check(webrtc::dc_send(db, b, un, m, true, now) == 0, "unordered");
        check(webrtc::dc_send(db, b, rx, m, true, now) == 0, "rexmit 0");
        check(webrtc::dc_send(db, b, chat, m, true, now) == 0, "ordered");
    }
    var n_un = 0;
    var n_rx = 0;
    var n_chat = 0;
    var in_order = true;
    check(run(a, b, w, now, now + 300000000) {
        loop {
            var m: u8[>..] = [];
            let ev, id, is_string = webrtc::dc_read(da, a, m);
            if ev == webrtc::DC_EVENT_NONE { break; }
            if id == un { n_un++; }
            if id == rx { n_rx++; }
            if id == chat {
                var e: u8[>..] = [];
                ::format(e, "m", n_chat);
                for j in 150 { e.push('.'); }
                if m != e { in_order = false; }
                n_chat++;
            }
        }
        n_un == 60 && n_chat == 60 && b.out_n == 0 && !b.send_fwd
    }, "over loss");
    check(in_order && n_rx <= 60, "ordered in order");
    print("over loss: unordered ", n_un, "/60, ordered ", n_chat, "/60 in order, rexmit-0 ", n_rx, "/60 (", b.abandoned,
          " abandoned, ", b.fwd_sent, " FORWARD TSNs)");
    w = wire(0, 0, 0);

    // a closes chat; b closes its rexmit channel: both sides see both close.
    webrtc::dc_close(da, a, chat);
    webrtc::dc_close(db, b, rx);
    check(webrtc::dc_send(da, a, chat, "late", true, now) == webrtc::DC_ERR_CLOSED, "closed for sending");
    check(run(a, b, w, now, now + 5000000) {
        let x = pump(da, a, la);
        let y = pump(db, b, lb);
        webrtc::dc_state(da, chat) == webrtc::DC_CLOSED && webrtc::dc_state(db, chat) == webrtc::DC_CLOSED
            && webrtc::dc_state(da, rx) == webrtc::DC_CLOSED && webrtc::dc_state(db, rx) == webrtc::DC_CLOSED
            && webrtc::sctp_stream_reset_done(a, chat) && webrtc::sctp_stream_reset_done(b, rx)
    }, "closed both ways");
    print("a:\n", la, "b:\n", lb);
    la.clear();
    lb.clear();
    // Its id is free again.
    let again = webrtc::dc_open(da, a, webrtc::dc_config("again"), now);
    check(again == 0, "id 0 again");
    check(webrtc::dc_send(da, a, again, "second life", true, now) == 0, "send");
    check(run(a, b, w, now, now + 5000000) {
        let x = pump(da, a, la);
        let y = pump(db, b, lb);
        webrtc::dc_state(da, again) == webrtc::DC_OPEN && lb.len > 30
    }, "a channel on the reused id");
    print("a:\n", la, "b:\n", lb);
    la.clear();
    lb.clear();

    // The association ends: every channel closes.
    webrtc::sctp_abort(a, "bye");
    check(run(a, b, w, now, now + 5000000) {
        let x = pump(da, a, la);
        let y = pump(db, b, lb);
        webrtc::sctp_closed(b) && x + y == 0
    }, "the end");
    print("a:\n", la, "b:\n", lb);
    print("datachannel: ", checks, " checks");
}
