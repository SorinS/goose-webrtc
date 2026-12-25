// webrtc.dtls: a client and a server in one program, datagrams passed
// between them in memory with a simulated clock. The handshake with
// certificates both ways and its SRTP keys; every suite with every group;
// SRTP profile negotiation; the cookie exchange, in a connection and for
// a listener; a channel that loses, duplicates and reorders datagrams
// with a small MTU, so that handshake messages are fragmented and flights
// retransmitted; fragments arriving in reverse; the retransmission timer
// and the handshake's timeout; wrong fingerprints refused both ways;
// replayed and forged records dropped; extended master secret modes; an
// RSA client certificate; close_notify; the fingerprint helpers and the
// replay window on their own.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.tls;
import crypto.x509;
import crypto.x509.keys;
import crypto.x509.create;
import webrtc.dtls;

var checks = 0;

fn check(ok: bool, what: const u8[:]) {
    checks++;
    if !ok {
        print("FAIL ", what);
        exit(1);
    }
}

// A deterministic generator, for the lossy channel.
var seed: u64 = 12345;
fn rnd(n: i64) -> i64 {
    seed = seed * 6364136223846793005 + 1442695040888963407;
    return ((seed >> 33) % n as! u64) as! i64;
}

// The channel: what is in flight each way, and how it misbehaves (percent
// of datagrams lost and duplicated; whether their order is shuffled).
struct Wire {
    loss: i64, dup: i64, reorder: bool,
    to_s: u8[..2048][96], n_s: i64,
    to_c: u8[..2048][96], n_c: i64,
    sent: i64, largest: i64,
}

var w = Wire { loss: 0, dup: 0, reorder: false, to_s: [[]; 96], n_s: 0, to_c: [[]; 96], n_c: 0, sent: 0, largest: 0 };

fn wire(loss: i64, dup: i64, reorder: bool) {
    w.loss = loss; w.dup = dup; w.reorder = reorder; w.n_s = 0; w.n_c = 0; w.sent = 0; w.largest = 0;
}

fn carry(d: const u8[:], to_server: bool) {
    w.sent++;
    w.largest = ::max(w.largest, d.len);
    if rnd(100) < w.loss { return; }
    let copies = if rnd(100) < w.dup { 2 } else { 1 };
    for k in copies {
        if to_server && w.n_s < 96 { w.to_s[w.n_s].clear(); w.to_s[w.n_s].append(d); w.n_s++; }
        if !to_server && w.n_c < 96 { w.to_c[w.n_c].clear(); w.to_c[w.n_c].append(d); w.n_c++; }
    }
}

fn shuffle(q: u8[..2048][96]&, n: i64) {
    for i in n {
        let j = rnd(n);
        let t = q[i];
        q[i] = q[j];
        q[j] = t;
    }
}

fn fire(c: webrtc::DtlsConn&, now: i64) {
    let t = webrtc::dtls_next_timeout(c);
    if t != 0 && t <= now { webrtc::dtls_on_timeout(c, now); }
}

// Runs both ends until F says to stop or nothing more can happen:
// datagrams cross in a millisecond, timers fire as the clock reaches them.
fn run<F>(c: webrtc::DtlsConn&, s: webrtc::DtlsConn&, now: i64&) {
    for step in 20000 {
        for k in 256 { let d = webrtc::dtls_poll(c, now); if d.len == 0 { break; } carry(d, true); }
        for k in 256 { let d = webrtc::dtls_poll(s, now); if d.len == 0 { break; } carry(d, false); }
        if w.n_s == 0 && w.n_c == 0 {
            if F(c, s) { return; }
            // Nothing in flight: the clock jumps to the next timer.
            var t = webrtc::dtls_next_timeout(c);
            let ts = webrtc::dtls_next_timeout(s);
            if ts != 0 && (t == 0 || ts < t) { t = ts; }
            if t == 0 { return; }
            if t > now { now = t; }
            fire(c, now);
            fire(s, now);
            continue;
        }
        now += 1000;
        if w.reorder { shuffle(w.to_s, w.n_s); shuffle(w.to_c, w.n_c); }
        for k in w.n_s { webrtc::dtls_recv(s, w.to_s[k], now); }
        w.n_s = 0;
        for k in w.n_c { webrtc::dtls_recv(c, w.to_c[k], now); }
        w.n_c = 0;
        fire(c, now);
        fire(s, now);
    }
}

fn both_up(c: const webrtc::DtlsConn&, s: const webrtc::DtlsConn&) -> bool { webrtc::dtls_connected(c) && webrtc::dtls_connected(s) }
fn either_down(c: const webrtc::DtlsConn&, s: const webrtc::DtlsConn&) -> bool { webrtc::dtls_failed(c) || webrtc::dtls_failed(s) }
fn never(c: const webrtc::DtlsConn&, s: const webrtc::DtlsConn&) -> bool { false }

let ADDR = "192.0.2.1:5000";

let CERT_A = webrtc::dtls_generate_certificate();
let CERT_B = webrtc::dtls_generate_certificate();

// The two sides' configurations, each knowing the other's fingerprint.
fn configs() -> webrtc::DtlsConfig, webrtc::DtlsConfig {
    var cc = webrtc::dtls_config(CERT_A);
    var sc = webrtc::dtls_config(CERT_B);
    cc.remote_fingerprint.append(webrtc::dtls_fingerprint(CERT_B.der));
    sc.remote_fingerprint.append(webrtc::dtls_fingerprint(CERT_A.der));
    return cc, sc;
}

// Both sides' SRTP keys agree, crossed: what one protects with, the
// other opens with.
fn srtp_agree(c: const webrtc::DtlsConn&, s: const webrtc::DtlsConn&) -> bool {
    let kc, okc = webrtc::dtls_srtp_keys(c);
    let ks, oks = webrtc::dtls_srtp_keys(s);
    let kl, sl = webrtc::dtls_srtp_key_lengths(kc.profile);
    return okc && oks && kc.profile == ks.profile && kc.client_key == ks.client_key && kc.server_key == ks.server_key &&
           kc.client_salt == ks.client_salt && kc.server_salt == ks.server_salt && kc.local_key == ks.remote_key &&
           kc.remote_salt == ks.local_salt && kc.client_key.len == kl && kc.server_salt.len == sl && kc.client_key != kc.server_key;
}

// One message each way; whether both arrived whole.
fn exchange(c: webrtc::DtlsConn&, s: webrtc::DtlsConn&, now: i64&) -> bool {
    if !webrtc::dtls_send(c, "from the client") || !webrtc::dtls_send(s, "from the server") { return false; }
    run(c, s, now, never);
    let a, oka = webrtc::dtls_read(s);
    let b, okb = webrtc::dtls_read(c);
    return oka && okb && a == "from the client" && b == "from the server";
}

fn handshake() {
    let cc, sc = configs();
    var now: i64 = 1000000;
    wire(0, 0, false);
    var c = webrtc::dtls_client(cc, now);
    var s = webrtc::dtls_server(sc, ADDR, now);
    run(c, s, now, both_up);
    check(both_up(c, s), "handshake");
    let st = webrtc::dtls_connection_state(c);
    let ss = webrtc::dtls_connection_state(s);
    check(st.is_client && !ss.is_client, "roles");
    check(st.suite == 0xc02b && ss.suite == 0xc02b, "the first suite");
    check(st.group == webrtc::DTLS_GROUP_X25519 && ss.group == st.group, "X25519");
    check(st.extended_master_secret && ss.extended_master_secret, "extended master secret");
    check(st.srtp_profile == webrtc::DTLS_SRTP_AEAD_AES_128_GCM && webrtc::dtls_srtp_profile(s) == st.srtp_profile,
          "the first SRTP profile");
    check(srtp_agree(c, s), "SRTP keys");
    let e1, ok1 = webrtc::dtls_export_keying_material(c, "EXPERIMENTAL test", 32);
    let e2, ok2 = webrtc::dtls_export_keying_material(s, "EXPERIMENTAL test", 32);
    let e3, ok3 = webrtc::dtls_export_keying_material(s, "EXPERIMENTAL test", "ctx", 32);
    let e4, ok4 = webrtc::dtls_export_keying_material(s, "master secret", 32);
    check(ok1 && ok2 && ok3 && !ok4 && e1 == e2 && e1.len == 32 && e3 != e2, "the exporter");
    check(webrtc::dtls_peer_certificate(c) == CERT_B.der[..] && webrtc::dtls_peer_certificate(s) == CERT_A.der[..],
          "each side has the other's certificate");
    check(exchange(c, s, now), "data both ways");
    // A record as large as allowed, in one datagram.
    var big: u8[>..] = [];
    for i in 16384 { big.push((i % 251) as! u8); }
    check(webrtc::dtls_send(c, big), "a full record");
    var over: u8[>..] = [];
    over.append(big);
    over.push(0);
    check(!webrtc::dtls_send(c, over), "a record too long refused");
    let bd = webrtc::dtls_poll(c, now);
    check(bd.len == 13 + 16384 + 24, "a record of 16 KB in a datagram");
    webrtc::dtls_recv(s, bd, now);
    let got, okg = webrtc::dtls_read(s);
    check(okg && got == big, "a full record arrives");
    // close_notify, answered.
    webrtc::dtls_close(c);
    run(c, s, now, never);
    check(webrtc::dtls_closed(c) && webrtc::dtls_closed(s), "close_notify both ways");
    check(!webrtc::dtls_send(c, "late"), "nothing sent after closing");
    print("handshake ok");
}

fn suites_and_groups() {
    let suites: u16[3] = [0xc02b, 0xc02c, 0xcca9];
    let groups: u16[3] = [webrtc::DTLS_GROUP_X25519, webrtc::DTLS_GROUP_P256, webrtc::DTLS_GROUP_P384];
    for su in suites {
        for g in groups {
            var cc, sc = configs();
            sc.suites.clear();
            sc.suites.push(su);                         // the server takes one, the client offers all
            cc.groups.clear();
            cc.groups.push(g);
            var now: i64 = 1000000;
            wire(0, 0, false);
            var c = webrtc::dtls_client(cc, now);
            var s = webrtc::dtls_server(sc, ADDR, now);
            run(c, s, now, both_up);
            let st = webrtc::dtls_connection_state(c);
            check(both_up(c, s) && st.suite == su && st.group == g && webrtc::dtls_connection_state(s).group == g,
                  "a suite and group");
            check(srtp_agree(c, s) && exchange(c, s, now), "keys and data under a suite and group");
        }
    }
    print("suites and groups ok");
}

// Connects two configurations over a clean wire; the two connections.
fn pair(cc: const webrtc::DtlsConfig&, sc: const webrtc::DtlsConfig&) -> webrtc::DtlsConn, webrtc::DtlsConn {
    var now: i64 = 1000000;
    wire(0, 0, false);
    var c = webrtc::dtls_client(cc, now);
    var s = webrtc::dtls_server(sc, ADDR, now);
    run(c, s, now, both_up);
    return c, s;
}

fn srtp_profiles() {
    // The server's preference among what the client offers.
    var cc, sc = configs();
    cc.srtp_profiles.clear();
    cc.srtp_profiles.push(webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_80);
    cc.srtp_profiles.push(webrtc::DTLS_SRTP_AEAD_AES_256_GCM);
    cc.srtp_profiles.push(webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_32);
    sc.srtp_profiles.clear();
    sc.srtp_profiles.push(webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_32);
    sc.srtp_profiles.push(webrtc::DTLS_SRTP_AEAD_AES_256_GCM);
    var c, s = pair(cc, sc);
    check(both_up(c, s) && webrtc::dtls_srtp_profile(c) == webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_32, "the server's first profile");
    check(srtp_agree(c, s), "SHA1_32 keys");
    // Each profile alone, its key and salt lengths.
    let profiles: u16[4] = [webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_80, webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_32,
                            webrtc::DTLS_SRTP_AEAD_AES_128_GCM, webrtc::DTLS_SRTP_AEAD_AES_256_GCM];
    let key_lens: i64[4] = [16, 16, 16, 32];
    let salt_lens: i64[4] = [14, 14, 12, 12];
    for i in 4 {
        var cc2, sc2 = configs();
        sc2.srtp_profiles.clear();
        sc2.srtp_profiles.push(profiles[i]);
        var c2, s2 = pair(cc2, sc2);
        let k, ok = webrtc::dtls_srtp_keys(c2);
        check(both_up(c2, s2) && ok && k.profile == profiles[i] && k.client_key.len == key_lens[i] &&
              k.client_salt.len == salt_lens[i] && srtp_agree(c2, s2), "a profile's keys");
    }
    // No profile in common: the server refuses (insufficient_security), as pion does.
    var cc3, sc3 = configs();
    cc3.srtp_profiles.clear();
    cc3.srtp_profiles.push(webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_80);
    sc3.srtp_profiles.clear();
    sc3.srtp_profiles.push(webrtc::DTLS_SRTP_AEAD_AES_128_GCM);
    var now: i64 = 1000000;
    wire(0, 0, false);
    var c3 = webrtc::dtls_client(cc3, now);
    var s3 = webrtc::dtls_server(sc3, ADDR, now);
    run(c3, s3, now, either_down);
    let a3, r3 = webrtc::dtls_alert(c3);
    check(webrtc::dtls_failed(s3) && webrtc::dtls_failed(c3) && a3 == 71 && r3, "no common profile");
    // Neither side configured for SRTP: a plain DTLS connection.
    var cc4, sc4 = configs();
    cc4.srtp_profiles.clear();
    sc4.srtp_profiles.clear();
    var c4, s4 = pair(cc4, sc4);
    let k4, ok4 = webrtc::dtls_srtp_keys(c4);
    check(both_up(c4, s4) && !ok4 && webrtc::dtls_srtp_profile(s4) == 0, "no SRTP");
    print("srtp profiles ok");
}

// The handshake's first datagram, the client's, in a record: its type
// and the handshake message's type.
fn first_types(d: const u8[:]) -> u8, u8 { return d[0], d[13]; }

fn cookies() {
    let cc, sc = configs();
    var now: i64 = 1000000;
    var c = webrtc::dtls_client(cc, now);
    var s = webrtc::dtls_server(sc, ADDR, now);
    let ch1 = webrtc::dtls_poll(c, now);
    webrtc::dtls_recv(s, ch1, now);
    let hvr = webrtc::dtls_poll(s, now);
    let rt, mt = first_types(hvr);
    check(rt == tls::CT_HANDSHAKE && mt == webrtc::DTLS_HS_HELLO_VERIFY_REQUEST, "a HelloVerifyRequest");
    check(s.hs == webrtc::DTLS_SV_WAIT_HELLO && webrtc::dtls_poll(s, now).len == 0 && webrtc::dtls_next_timeout(s) == s.started + sc.handshake_timeout,
          "the server keeps nothing and sets no timer");
    // The listener's view: the same answer, with no connection.
    let r1, acc1 = webrtc::dtls_hello_verify(sc, ADDR, ch1);
    check(!acc1 && r1 == hvr, "a listener's HelloVerifyRequest, the same");
    webrtc::dtls_recv(c, hvr, now);
    let ch2 = webrtc::dtls_poll(c, now);
    check(ch2.len > ch1.len, "the ClientHello again, with the cookie");
    let r2, acc2 = webrtc::dtls_hello_verify(sc, ADDR, ch2);
    check(acc2 && r2.len == 0, "the cookie verifies");
    let r3, acc3 = webrtc::dtls_hello_verify(sc, "192.0.2.2:5000", ch2);
    check(!acc3 && r3.len > 0, "not from another address");
    var sc2 = sc;
    assert(::random_bytes(sc2.cookie_secret));
    let r4, acc4 = webrtc::dtls_hello_verify(sc2, ADDR, ch2);
    check(!acc4, "not under another secret");
    // A ClientHello with the cookie but another random is refused.
    var forged: u8[>..] = [];
    forged.append(ch2);
    forged[13 + 12 + 2] ^= 1;
    let r5, acc5 = webrtc::dtls_hello_verify(sc, ADDR, forged);
    check(!acc5, "a changed ClientHello");
    let r6, acc6 = webrtc::dtls_hello_verify(sc, ADDR, "not dtls");
    check(!acc6 && r6.len == 0, "noise gets nothing");
    // The connection goes on from the second ClientHello.
    webrtc::dtls_recv(s, ch2, now);
    wire(0, 0, false);
    run(c, s, now, both_up);
    check(both_up(c, s) && srtp_agree(c, s), "after the cookie");
    // Without the cookie exchange (pion's InsecureSkipVerifyHello).
    var sc3 = sc;
    sc3.skip_hello_verify = true;
    var c3 = webrtc::dtls_client(cc, now);
    var s3 = webrtc::dtls_server(sc3, ADDR, now);
    let first = webrtc::dtls_poll(c3, now);
    let r7, acc7 = webrtc::dtls_hello_verify(sc3, ADDR, first);
    check(acc7, "a listener that skips the cookie");
    webrtc::dtls_recv(s3, first, now);
    let sh = webrtc::dtls_poll(s3, now);
    let rt3, mt3 = first_types(sh);
    check(mt3 == tls::HS_SERVER_HELLO, "a ServerHello at once");
    webrtc::dtls_recv(c3, sh, now);
    run(c3, s3, now, both_up);
    check(both_up(c3, s3) && srtp_agree(c3, s3), "without the cookie");
    print("cookies ok");
}

// A lossy, duplicating, reordering channel with a small MTU: the
// handshake is fragmented, flights are retransmitted, and it completes;
// data that arrives arrives once.
fn lossy() {
    for round in 6 {
        var cc, sc = configs();
        cc.mtu = 260;
        sc.mtu = 260;
        // No time limit: at 35% loss a handshake may need many rounds.
        cc.handshake_timeout = 0;
        sc.handshake_timeout = 0;
        cc.suites.clear();
        cc.suites.push(if round % 3 == 0 { 0xc02b } else if round % 3 == 1 { 0xc02c } else { 0xcca9 });
        var now: i64 = 1000000;
        wire(if round < 3 { 20 } else { 35 }, 15, true);
        var c = webrtc::dtls_client(cc, now);
        var s = webrtc::dtls_server(sc, ADDR, now);
        run(c, s, now, both_up);
        check(both_up(c, s), "a handshake over a lossy channel");
        check(w.largest <= 260, "datagrams within the MTU");
        check(srtp_agree(c, s), "keys over a lossy channel");
        for i in 40 { check(webrtc::dtls_send(c, str("message ", i)), "send"); }
        run(c, s, now, never);
        var seen: bool[40] = [false; 40];
        var n = 0;
        var twice = false;
        var bad = false;
        loop {
            let d, ok = webrtc::dtls_read(s);
            if !ok { break; }
            let k, okk = parse_int(d[8..], 10);
            if !okk || k < 0 || k >= 40 || d[..8] != "message " { bad = true; continue; }
            if seen[k] { twice = true; }
            seen[k] = true;
            n++;
        }
        check(!bad && !twice && n > 0, "every message at most once");
    }
    print("lossy ok");
}

// Each flight delivered fragment by fragment in reverse, with an MTU that
// cuts every message small.
fn reversed() {
    var cc, sc = configs();
    cc.mtu = 120;
    sc.mtu = 120;
    var now: i64 = 1000000;
    var c = webrtc::dtls_client(cc, now);
    var s = webrtc::dtls_server(sc, ADDR, now);
    var q: u8[..2048][64] = [[]; 64];
    var largest = 0;
    for round in 10 {
        var n = 0;
        loop { let d = webrtc::dtls_poll(c, now); if d.len == 0 || n == 64 { break; } largest = ::max(largest, d.len); q[n].clear(); q[n].append(d); n++; }
        for k in n { webrtc::dtls_recv(s, q[n - 1 - k], now); }
        n = 0;
        loop { let d = webrtc::dtls_poll(s, now); if d.len == 0 || n == 64 { break; } largest = ::max(largest, d.len); q[n].clear(); q[n].append(d); n++; }
        for k in n { webrtc::dtls_recv(c, q[n - 1 - k], now); }
        now += 1000;
    }
    check(both_up(c, s) && srtp_agree(c, s), "fragments in reverse");
    check(largest <= 120, "datagrams within a small MTU");
    print("reassembly ok");
}

// The retransmission timer: 1 s, doubling, at most 60 s; the handshake
// given up after its time.
fn timers() {
    var cc, sc = configs();
    cc.handshake_timeout = 0;
    var now: i64 = 1000000;
    var c = webrtc::dtls_client(cc, now);
    let first = webrtc::dtls_poll(c, now);
    check(webrtc::dtls_next_timeout(c) == now + 1000000, "the first timer, 1 s");
    var intervals: i64[>..] = [];
    var at = now;
    for i in 8 {
        let t = webrtc::dtls_next_timeout(c);
        intervals.push(t - at);
        at = t;
        webrtc::dtls_on_timeout(c, t);
        let again = webrtc::dtls_poll(c, t);
        check(again.len == first.len && again[13..] == first[13..] && again[..11] != first[..11],
              "the same ClientHello, a new record number");
    }
    let want: i64[8] = [1000000, 2000000, 4000000, 8000000, 16000000, 32000000, 60000000, 60000000];
    check(intervals == want[..], "doubling, to 60 s");
    var cc2 = cc;
    cc2.handshake_timeout = 30000000;
    var c2 = webrtc::dtls_client(cc2, 0);
    var t = 0;
    for i in 20 {
        let n = webrtc::dtls_next_timeout(c2);
        if n == 0 { break; }
        webrtc::dtls_on_timeout(c2, n);
        if !webrtc::dtls_failed(c2) && i > 0 { check(n - t <= 60000000, "at most 60 s"); }
        t = n;
    }
    check(webrtc::dtls_failed(c2) && c2.timed_out && webrtc::dtls_next_timeout(c2) == 0, "the handshake times out");
    var cc3 = cc;
    cc3.max_flight_interval = 3000000;
    var c3 = webrtc::dtls_client(cc3, 0);
    var prev = 0;
    for i in 6 { let n = webrtc::dtls_next_timeout(c3); if i >= 3 { check(n - prev == 3000000, "a lower cap"); } prev = n; webrtc::dtls_on_timeout(c3, n); }
    print("timers ok");
}

fn fingerprints() {
    // The client refuses a server whose certificate is not the one SDP named.
    var cc, sc = configs();
    let other = webrtc::dtls_generate_certificate();
    cc.remote_fingerprint.clear();
    cc.remote_fingerprint.append(webrtc::dtls_fingerprint(other.der));
    var now: i64 = 1000000;
    wire(0, 0, false);
    var c = webrtc::dtls_client(cc, now);
    var s = webrtc::dtls_server(sc, ADDR, now);
    run(c, s, now, either_down);
    let ac, rc = webrtc::dtls_alert(c);
    let a_s, rs = webrtc::dtls_alert(s);
    check(webrtc::dtls_failed(c) && ac == tls::ALERT_BAD_CERTIFICATE && !rc, "the client refuses a wrong fingerprint");
    check(webrtc::dtls_failed(s) && a_s == tls::ALERT_BAD_CERTIFICATE && rs, "and tells the server");
    check(!webrtc::dtls_send(c, "x"), "a failed connection sends nothing");
    // The server likewise.
    var cc2, sc2 = configs();
    sc2.remote_fingerprint.clear();
    sc2.remote_fingerprint.append(webrtc::dtls_fingerprint(other.der, "sha-384"));
    wire(0, 0, false);
    var c2 = webrtc::dtls_client(cc2, now);
    var s2 = webrtc::dtls_server(sc2, ADDR, now);
    run(c2, s2, now, either_down);
    let ac2, rc2 = webrtc::dtls_alert(c2);
    check(webrtc::dtls_failed(s2) && webrtc::dtls_failed(c2) && ac2 == tls::ALERT_BAD_CERTIFICATE && rc2,
          "the server refuses a wrong fingerprint");
    // The helpers.
    let fp = webrtc::dtls_fingerprint(CERT_A.der);
    check(fp.len == 8 + 32 * 3 - 1 && fp[..8] == "sha-256 " && fp[10] == ':', "the SDP form");
    var lower: u8[>..] = [];
    for ch in fp { lower.push(if ch >= 'A' && ch <= 'F' { ch + 32 } else { ch }); }
    check(webrtc::dtls_fingerprint_matches(CERT_A.der, fp) && webrtc::dtls_fingerprint_matches(CERT_A.der, lower),
          "either case");
    var upper_alg: u8[>..] = [];
    upper_alg.append("SHA-256");
    upper_alg.append(fp[7..]);
    check(webrtc::dtls_fingerprint_matches(CERT_A.der, upper_alg), "the algorithm in any case");
    check(!webrtc::dtls_fingerprint_matches(CERT_B.der, fp), "another certificate");
    check(webrtc::dtls_fingerprint_matches(CERT_A.der, webrtc::dtls_fingerprint(CERT_A.der, "sha-1")) &&
          webrtc::dtls_fingerprint_matches(CERT_A.der, webrtc::dtls_fingerprint(CERT_A.der, "sha-512")), "SHA-1 and SHA-512");
    check(!webrtc::dtls_fingerprint_matches(CERT_A.der, "sha-256") && !webrtc::dtls_fingerprint_matches(CERT_A.der, "md5 00:11") &&
          !webrtc::dtls_fingerprint_matches(CERT_A.der, fp[..fp.len - 1]) && !webrtc::dtls_fingerprint_matches("", fp),
          "malformed fingerprints");
    var nocolon: u8[>..] = [];
    nocolon.append(fp);
    nocolon[10] = '-';
    check(!webrtc::dtls_fingerprint_matches(CERT_A.der, nocolon), "the colons");
    // A certificate loaded from DER, and one whose key is not its own.
    let k, okk = x509::marshal_pkcs8(CERT_A.key);
    let la, oka = webrtc::dtls_certificate(CERT_A.der, k);
    let lb, okb = webrtc::dtls_certificate(CERT_B.der, k);
    check(okk && oka && la.der == CERT_A.der && !okb, "loading a certificate");
    print("fingerprints ok");
}

fn replays() {
    var cc, sc = configs();
    var c, s = pair(cc, sc);
    var now: i64 = 2000000;
    check(webrtc::dtls_send(c, "once"), "send");
    let d = webrtc::dtls_poll(c, now);
    webrtc::dtls_recv(s, d, now);
    webrtc::dtls_recv(s, d, now);
    let a, oka = webrtc::dtls_read(s);
    let b, okb = webrtc::dtls_read(s);
    check(oka && a == "once" && !okb, "a replayed record dropped");
    // A forged one: dropped without a word, the connection unharmed.
    check(webrtc::dtls_send(c, "twice"), "send");
    var f: u8[>..] = [];
    f.append(webrtc::dtls_poll(c, now));
    f[f.len - 1] ^= 0x80;
    webrtc::dtls_recv(s, f, now);
    let x, okx = webrtc::dtls_read(s);
    check(!okx && webrtc::dtls_connected(s), "a forged record dropped");
    // Records within the window but out of order are taken; one too old is not.
    var later: u8[..2048][70] = [[]; 70];
    for i in 70 {
        check(webrtc::dtls_send(c, str("r", i)), "send");
        later[i].append(webrtc::dtls_poll(c, now));
    }
    webrtc::dtls_recv(s, later[69], now);
    webrtc::dtls_recv(s, later[10], now);        // 59 behind: within 64
    webrtc::dtls_recv(s, later[2], now);         // 67 behind: too old
    let r1, ok1 = webrtc::dtls_read(s);
    let r2, ok2 = webrtc::dtls_read(s);
    let r3, ok3 = webrtc::dtls_read(s);
    check(ok1 && r1 == "r69" && ok2 && r2 == "r10" && !ok3, "the window");
    // Plaintext records once keys are in use: an alert ignored.
    var fake: u8[>..] = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 99, 0, 2, 2, 40];
    webrtc::dtls_recv(s, fake, now);
    check(webrtc::dtls_connected(s), "a plaintext alert ignored");
    // The window on its own.
    var rw = webrtc::dtls_replay();
    check(webrtc::dtls_replay_fresh(rw, 0, 64), "fresh at first");
    webrtc::dtls_replay_mark(rw, 0);
    webrtc::dtls_replay_mark(rw, 100);
    check(!webrtc::dtls_replay_fresh(rw, 0, 64) && !webrtc::dtls_replay_fresh(rw, 100, 64) && webrtc::dtls_replay_fresh(rw, 99, 64) &&
          webrtc::dtls_replay_fresh(rw, 37, 64) && !webrtc::dtls_replay_fresh(rw, 36, 64) && webrtc::dtls_replay_fresh(rw, 101, 64) &&
          !webrtc::dtls_replay_fresh(rw, 90, 8), "the window's edges");
    print("replay ok");
}

fn ems_modes() {
    // A client without the extension, a server that requires it.
    var cc, sc = configs();
    cc.extended_master_secret = webrtc::DTLS_EMS_DISABLE;
    var now: i64 = 1000000;
    wire(0, 0, false);
    var c = webrtc::dtls_client(cc, now);
    var s = webrtc::dtls_server(sc, ADDR, now);
    run(c, s, now, either_down);
    let a, r = webrtc::dtls_alert(c);
    check(webrtc::dtls_failed(s) && a == 71 && r, "the server requires extended master secret");
    // A server that does not take it, a client that only asks: the old master secret.
    var cc2, sc2 = configs();
    cc2.extended_master_secret = webrtc::DTLS_EMS_REQUEST;
    sc2.extended_master_secret = webrtc::DTLS_EMS_DISABLE;
    var c2, s2 = pair(cc2, sc2);
    check(both_up(c2, s2) && !webrtc::dtls_connection_state(c2).extended_master_secret && srtp_agree(c2, s2),
          "without extended master secret");
    // A client that requires it, a server that does not take it.
    var cc3, sc3 = configs();
    sc3.extended_master_secret = webrtc::DTLS_EMS_DISABLE;
    wire(0, 0, false);
    var c3 = webrtc::dtls_client(cc3, now);
    var s3 = webrtc::dtls_server(sc3, ADDR, now);
    run(c3, s3, now, either_down);
    let a3, r3 = webrtc::dtls_alert(c3);
    check(webrtc::dtls_failed(c3) && a3 == 71 && !r3, "the client requires extended master secret");
    print("extended master secret ok");
}

fn client_auth() {
    // A server that asks for no certificate: the client sends none.
    var cc, sc = configs();
    sc.client_auth = webrtc::DTLS_NO_CLIENT_CERT;
    var c, s = pair(cc, sc);
    check(both_up(c, s) && webrtc::dtls_peer_certificate(s).len == 0 && srtp_agree(c, s), "no client certificate");
    // An RSA client certificate, its CertificateVerify by RSA-PSS.
    let rk = x509::generate_key(x509::KEY_RSA, 2048);
    var t, okt = x509::template("CN=WebRTC", 1700000000, 2100000000);
    let der, e = x509::create_certificate(t, x509::marshal_public_key(rk), rk);
    check(okt && e == x509::OK, "an RSA certificate");
    var rsa = webrtc::dtls_no_certificate();
    rsa.der.append(der);
    rsa.key = rk;
    var cc2 = webrtc::dtls_config(rsa);
    var sc2 = webrtc::dtls_config(CERT_B);
    sc2.remote_fingerprint.append(webrtc::dtls_fingerprint(rsa.der));
    var c2, s2 = pair(cc2, sc2);
    check(both_up(c2, s2) && webrtc::dtls_peer_certificate(s2) == rsa.der[..] && srtp_agree(c2, s2), "an RSA client certificate");
    print("client certificates ok");
}

fn main() {
    handshake();
    suites_and_groups();
    srtp_profiles();
    cookies();
    lossy();
    reversed();
    timers();
    fingerprints();
    replays();
    ems_modes();
    client_auth();
    print(checks, " checks");
}
