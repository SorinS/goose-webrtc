// webrtc.dtls: DTLS 1.2 (RFC 6347) as WebRTC uses it (RFC 8827, RFC
// 5764), after Go's pion/dtls; both sides. The connection is sans-IO,
// as goose-quic's: dtls_recv takes a datagram and the time, dtls_poll
// gives the datagrams to send, dtls_next_timeout says when it next wants
// to be woken and dtls_on_timeout wakes it; the caller carries the
// datagrams (over ICE's route, or with webrtc.udp's dtls_dial and
// dtls_accept on a socket of their own). Times are microseconds; start
// the clock above 0, which dtls_next_timeout gives for never.
//
//   var cfg = webrtc::dtls_config(webrtc::dtls_generate_certificate());
//   cfg.remote_fingerprint.append(fp_from_sdp);       // "sha-256 AB:CD:..."
//   var c = webrtc::dtls_client(cfg, now);            // or dtls_server(cfg, peer_addr, now)
//   loop {
//       for d in what arrived { webrtc::dtls_recv(c, d, now); }
//       if webrtc::dtls_next_timeout(c) != 0 && ... <= now { webrtc::dtls_on_timeout(c, now); }
//       loop { let d = webrtc::dtls_poll(c, now); if d.len == 0 { break; } send(d); }
//       if webrtc::dtls_connected(c) { break; }
//   }
//   let keys, ok = webrtc::dtls_srtp_keys(c);         // SRTP's master keys and salts
//   webrtc::dtls_send(c, sctp_packet);                // one record, one datagram
//   let data, got = webrtc::dtls_read(c);             // one record's data
//
// What it does: the full handshake with client certificates both ways
// (the server sends CertificateRequest; the client's CertificateVerify
// signs the transcript), ECDHE over X25519, P-256 or P-384, ECDSA
// certificates (RSA ones taken from a peer), the suites
// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, _AES_256_GCM_SHA384 and
// _CHACHA20_POLY1305_SHA256; extended_master_secret (RFC 7627; pion's
// three modes), empty renegotiation_info, supported_groups,
// ec_point_formats, signature_algorithms, use_srtp with its four
// profiles, and the RFC 5705 exporter that gives SRTP its keys (RFC 5764
// §4.2). The server's HelloVerifyRequest carries a stateless cookie, an
// HMAC of the client's address and hello (dtls_hello_verify answers a
// listener's datagrams with no connection at all). Handshake messages
// are fragmented to the path MTU (1200 by default) and reassembled in
// any order; records are never split across datagrams; flights are
// retransmitted on a timer (§4.2.4: 1 s, doubling, at most 60 s) and
// when the peer is seen retransmitting its own; duplicate records are
// dropped by the replay window (§4.1.2.6), and records that fail to open
// are dropped silently. Errors in the handshake send the fatal alert;
// close_notify closes.
//
// What it does not: chain validation (the peer's certificate is checked
// against the fingerprint SDP gave, dtls_fingerprint_matches, or by the
// caller with dtls_peer_certificate), resumption, renegotiation,
// connection IDs, PSK and CBC suites, DTLS 1.3.

namespace webrtc;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.tls;
import crypto.tls.schedule;
import crypto.bignum;
import crypto.bignum.x25519;
import crypto.bignum.ec;
import crypto.bignum.hmac;
import crypto.bignum.ct;
import crypto.bignum.sha256;
import crypto.bignum.sha512;
import crypto.asn1;
import crypto.x509;
import crypto.x509.keys;
import dtls_record;
import dtls_msg;
import dtls_cert;

// Extended master secret (pion's ExtendedMasterSecretType): offered and
// used when the peer does, required (a peer without it is refused), or
// neither offered nor accepted.
let DTLS_EMS_REQUEST: i64 = 0;
let DTLS_EMS_REQUIRE: i64 = 1;
let DTLS_EMS_DISABLE: i64 = 2;

// What a server asks of the client (pion's ClientAuthType, the modes that
// need no chain): no certificate; one if it has one; one, or the handshake
// fails (WebRTC's, the default here).
let DTLS_NO_CLIENT_CERT: i64 = 0;
let DTLS_REQUEST_CLIENT_CERT: i64 = 1;
let DTLS_REQUIRE_ANY_CLIENT_CERT: i64 = 2;

// The connection's state.
let DTLS_HANDSHAKING: i64 = 0;
let DTLS_CONNECTED: i64 = 1;
let DTLS_CLOSED: i64 = 2;          // close_notify sent or received
let DTLS_FAILED: i64 = 3;          // a fatal alert sent or received, or the handshake timed out

// Where the handshake is: the message each side waits for next.
let DTLS_CL_WAIT_HELLO: i64 = 1;       // HelloVerifyRequest or ServerHello
let DTLS_CL_WAIT_CERT: i64 = 2;
let DTLS_CL_WAIT_SKE: i64 = 3;
let DTLS_CL_WAIT_CR_SHD: i64 = 4;
let DTLS_CL_WAIT_SHD: i64 = 5;
let DTLS_CL_WAIT_FINISHED: i64 = 6;
let DTLS_SV_WAIT_HELLO: i64 = 10;      // a ClientHello with a good cookie
let DTLS_SV_WAIT_CERT: i64 = 11;
let DTLS_SV_WAIT_CKE: i64 = 12;
let DTLS_SV_WAIT_CV: i64 = 13;
let DTLS_SV_WAIT_FINISHED: i64 = 14;
let DTLS_HS_DONE: i64 = 20;

let DTLS_ALERT_INSUFFICIENT_SECURITY: u8 = 71;
let DTLS_ALERT_UNSUPPORTED_EXTENSION: u8 = 110;

// The defaults: pion's suites for ECDSA certificates, ChaCha20-Poly1305
// last; X25519 first; the SRTP profiles browsers offer, AEAD first.
let DTLS_DEFAULT_SUITES: u16[3] = [0xc02b, 0xc02c, 0xcca9];
let DTLS_DEFAULT_GROUPS: u16[3] = [0x001d, 0x0017, 0x0018];

// The key exchange groups (RFC 8422 §5.1.1, RFC 7748).
let DTLS_GROUP_P256: u16 = 0x0017;
let DTLS_GROUP_P384: u16 = 0x0018;
let DTLS_GROUP_X25519: u16 = 0x001d;
let DTLS_DEFAULT_SRTP: u16[4] = [0x0007, 0x0008, 0x0001, 0x0002];

// The signature schemes offered (signature_algorithms, and the server's
// CertificateRequest): ECDSA first, then RSA for peers with RSA
// certificates. Not Ed25519, whose TLS 1.2 CertificateVerify signs the
// messages themselves (tls's Log12 keeps their hashes).
let DTLS_SCHEMES: u16[9] = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601];

// What a connection is configured with (pion's Config). The certificate
// is sent by both sides; remote_fingerprint, when given, is the
// a=fingerprint value from the peer's SDP, and a peer certificate that
// does not match it fails the handshake with bad_certificate. mtu is the
// largest datagram sent; replay_window (1 to 64) how far behind the
// newest record one may arrive; the flight interval the retransmission
// timer's first value and the most it doubles to; handshake_timeout ends
// a handshake not done by then (0: none). A server's cookie secret is
// random per configuration; skip_hello_verify leaves the cookie exchange
// out (pion's InsecureSkipVerifyHello).
struct DtlsConfig {
    certificate: DtlsCertificate,
    suites: u16[..8], groups: u16[..8], srtp_profiles: u16[..8],
    extended_master_secret: i64,
    client_auth: i64,
    remote_fingerprint: u8[..256],
    mtu: i64,
    replay_window: i64,
    flight_interval: i64, max_flight_interval: i64,
    handshake_timeout: i64,
    skip_hello_verify: bool,
    cookie_secret: u8[32],
}

fn dtls_config(cert: DtlsCertificate) -> DtlsConfig {
    var cfg = DtlsConfig {
        certificate: cert, suites: [], groups: [], srtp_profiles: [],
        extended_master_secret: DTLS_EMS_REQUIRE, client_auth: DTLS_REQUIRE_ANY_CLIENT_CERT,
        remote_fingerprint: [], mtu: 1200, replay_window: 64,
        flight_interval: 1000000, max_flight_interval: 60000000, handshake_timeout: 30000000,
        skip_hello_verify: false, cookie_secret: [0; 32],
    };
    cfg.suites.append(DTLS_DEFAULT_SUITES);
    cfg.groups.append(DTLS_DEFAULT_GROUPS);
    cfg.srtp_profiles.append(DTLS_DEFAULT_SRTP);
    assert(::random_bytes(cfg.cookie_secret));
    return cfg;
}

// What the handshake settled (pion's State).
struct DtlsState {
    is_client: bool, suite: u16, group: u16, srtp_profile: u16, extended_master_secret: bool,
    read_epoch: u16, write_epoch: u16,
}

// One connection, either side.
struct DtlsConn {
    cfg: DtlsConfig,
    is_server: bool, state: i64, hs: i64,
    alert: u8,                         // the fatal alert sent, or received (alert_received)
    alert_received: bool, timed_out: bool,
    peer_addr: u8[..64],               // the server's: what the cookie binds
    started: i64, now: i64,
    // What the handshake negotiates and computes.
    suite: tls::Suite, group: u16, srtp_profile: u16, ems: bool, secure_reneg: bool,
    client_random: u8[32], server_random: u8[32], cookie: u8[..255], hvr_count: i64,
    ecdh_sk: u8[..66], peer_share: u8[..256],
    master: u8[..48], log: DtlsLog,
    cert_requested: bool, peer_schemes: u16[..32],
    peer_cert: u8[..8192],             // the peer's leaf certificate, DER
    // The record layer: epoch 0 is plaintext, epoch 1 under the keys; a
    // sequence number and replay window for each.
    write_epoch: u16, write_seq: u64[2], wkeys: DtlsKeys, has_wkeys: bool,
    rkeys: DtlsKeys, has_rkeys: bool, replay: DtlsReplay[2],
    rec_seq: u64,                      // the record being read's sequence number
    // Handshake messages: the next message_seq sent and expected, and the
    // messages in reassembly.
    send_seq: i64, recv_seq: i64, slots: DtlsSlot[8],
    ch: u8[..2048],                    // the client's latest ClientHello, whole
    // The last flight sent: entries of kind (0 handshake, 1
    // change_cipher_spec), epoch, length (2 bytes) and message; its
    // retransmission timer (0: none), and the last retransmission the
    // peer's own retransmission caused.
    flight: u8[..32768], rtx_at: i64, rtx_interval: i64, dup_resent_at: i64, dup_resent: bool,
    early: u8[..16384],                // records of epoch 1 that came before its keys
    early_ready: bool,
    close_sent: bool,
    out: u8[..65536], out_head: i64,   // datagrams to send, each after a 2-byte length
    app: u8[..65536], app_head: i64,   // records of application data received, likewise
}

fn dtls_new_conn(cfg: const DtlsConfig&, is_server: bool, now: i64) -> DtlsConn {
    let s, ok = tls::suite(tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    return DtlsConn {
        cfg: cfg, is_server: is_server, state: DTLS_HANDSHAKING,
        hs: if is_server { DTLS_SV_WAIT_HELLO } else { DTLS_CL_WAIT_HELLO },
        alert: 0, alert_received: false, timed_out: false, peer_addr: [], started: now, now: now,
        suite: s, group: 0, srtp_profile: 0, ems: false, secure_reneg: false,
        client_random: [0; 32], server_random: [0; 32], cookie: [], hvr_count: 0,
        ecdh_sk: [], peer_share: [], master: [], log: dtls_log(), cert_requested: false, peer_schemes: [], peer_cert: [],
        write_epoch: 0, write_seq: [0; 2], wkeys: dtls_no_keys(), has_wkeys: false,
        rkeys: dtls_no_keys(), has_rkeys: false, replay: [dtls_replay(); 2], rec_seq: 0,
        send_seq: 0, recv_seq: 0, slots: [dtls_slot(); 8], ch: [],
        flight: [], rtx_at: 0, rtx_interval: cfg.flight_interval, dup_resent_at: 0, dup_resent: false,
        early: [], early_ready: false, close_sent: false, out: [], out_head: 0, app: [], app_head: 0,
    };
}

// A client connection; its ClientHello is ready for dtls_poll.
fn dtls_client(cfg: const DtlsConfig&, now: i64) -> DtlsConn {
    var c = dtls_new_conn(cfg, false, now);
    assert(::random_bytes(c.client_random));
    dtls_send_client_hello(c);
    return c;
}

// A server connection for the client at peer_addr (any bytes that name
// it, such as its address and port as text: what the cookie binds).
fn dtls_server(cfg: const DtlsConfig&, peer_addr: const u8[:], now: i64) -> DtlsConn {
    var c = dtls_new_conn(cfg, true, now);
    c.peer_addr.append(peer_addr[..::min(peer_addr.len, c.peer_addr.cap)]);
    return c;
}

// --- What the application reads ----------------------------------------------------

fn dtls_connected(c: const DtlsConn&) -> bool { c.state == DTLS_CONNECTED }
fn dtls_handshaking(c: const DtlsConn&) -> bool { c.state == DTLS_HANDSHAKING }
fn dtls_failed(c: const DtlsConn&) -> bool { c.state == DTLS_FAILED }
fn dtls_closed(c: const DtlsConn&) -> bool { c.state == DTLS_CLOSED }

// The fatal alert that ended the connection, and whether the peer sent
// it (0, false: none, or the handshake timed out: c.timed_out).
fn dtls_alert(c: const DtlsConn&) -> u8, bool { return c.alert, c.alert_received; }

// The peer's certificate (DER), once it has come; for the caller's own
// fingerprint check (dtls_fingerprint_matches).
fn dtls_peer_certificate(c: const DtlsConn&) -> const u8[:] { c.peer_cert[..] }

// The SRTP protection profile negotiated (0: none).
fn dtls_srtp_profile(c: const DtlsConn&) -> u16 { c.srtp_profile }

fn dtls_connection_state(c: const DtlsConn&) -> DtlsState {
    DtlsState { is_client: !c.is_server, suite: c.suite.id, group: c.group, srtp_profile: c.srtp_profile,
                extended_master_secret: c.ems, read_epoch: if c.has_rkeys { 1 } else { 0 }, write_epoch: c.write_epoch }
}

// Keying material (RFC 5705) of a connected connection: len bytes for a
// label, without a context or with one; false when not connected or the
// label is one TLS itself uses.
fn dtls_export_keying_material(c: const DtlsConn&, label: const u8[:], len: i64) -> u8[>..], bool {
    let r, ok = dtls_export(c, label, "", false, len);
    return r, ok;
}

fn dtls_export_keying_material(c: const DtlsConn&, label: const u8[:], context: const u8[:], len: i64) -> u8[>..], bool {
    let r, ok = dtls_export(c, label, context, true, len);
    return r, ok;
}

fn dtls_export(c: const DtlsConn&, label: const u8[:], context: const u8[:], has_context: bool, len: i64) -> u8[>..], bool {
    var none: u8[>..] = [];
    if c.state != DTLS_CONNECTED || len < 0 || len > 65535 || context.len > 65535 { return none, false; }
    if label == "client finished" || label == "server finished" || label == "master secret" || label == "key expansion" ||
       label == "extended master secret" {
        return none, false;
    }
    return tls::export12(c.suite.hash, c.master, label, context, has_context, c.client_random, c.server_random, len), true;
}

// SRTP's keys from the handshake (RFC 5764 §4.2): the master keys and
// salts of the client's and the server's direction, and the same as this
// side's (local, which it protects with) and the peer's (remote).
struct DtlsSrtpKeys {
    profile: u16,
    client_key: u8[..32], client_salt: u8[..14], server_key: u8[..32], server_salt: u8[..14],
    local_key: u8[..32], local_salt: u8[..14], remote_key: u8[..32], remote_salt: u8[..14],
}

// The SRTP keys of a connected connection; false when no profile was
// negotiated.
fn dtls_srtp_keys(c: const DtlsConn&) -> DtlsSrtpKeys, bool {
    var k = DtlsSrtpKeys { profile: c.srtp_profile, client_key: [], client_salt: [], server_key: [], server_salt: [],
                           local_key: [], local_salt: [], remote_key: [], remote_salt: [] };
    let kl, sl = dtls_srtp_key_lengths(c.srtp_profile);
    if kl == 0 { return k, false; }
    let m, ok = dtls_export_keying_material(c, "EXTRACTOR-dtls_srtp", 2 * (kl + sl));
    if !ok { return k, false; }
    k.client_key.append(m[..kl]);
    k.server_key.append(m[kl..2 * kl]);
    k.client_salt.append(m[2 * kl..2 * kl + sl]);
    k.server_salt.append(m[2 * kl + sl..]);
    if c.is_server {
        k.local_key = k.server_key; k.local_salt = k.server_salt; k.remote_key = k.client_key; k.remote_salt = k.client_salt;
    } else {
        k.local_key = k.client_key; k.local_salt = k.client_salt; k.remote_key = k.server_key; k.remote_salt = k.server_salt;
    }
    return k, true;
}

// Whether a datagram is DTLS's when it shares a port with STUN, RTP and
// RTCP (RFC 7983 §7: a first byte from 20 to 63).
fn dtls_is_dtls(d: const u8[:]) -> bool { d.len > 0 && d[0] >= 20 && d[0] <= 63 }

// --- Datagrams out ------------------------------------------------------------------

// Queues a datagram; false (and it is dropped) when the queue is full.
fn dtls_queue(c: DtlsConn&, d: const u8[:]) -> bool {
    if d.len == 0 { return true; }
    if c.out.len + 2 + d.len > c.out.cap && c.out_head > 0 {
        let n = c.out.len - c.out_head;
        for i in n { c.out[i] = c.out[c.out_head + i]; }
        c.out.resize(n);
        c.out_head = 0;
    }
    if c.out.len + 2 + d.len > c.out.cap { return false; }
    c.out.push((d.len >> 8) as! u8);
    c.out.push(d.len as! u8);
    c.out.append(d);
    return true;
}

// The next datagram to send; empty when there is none.
fn dtls_poll(c: DtlsConn&, now: i64) -> u8[>..] {
    var d: u8[>..] = [];
    if c.out_head < c.out.len {
        let n = (c.out[c.out_head] as i64) << 8 | c.out[c.out_head + 1];
        d.append(c.out[c.out_head + 2..c.out_head + 2 + n]);
        c.out_head += 2 + n;
    }
    if c.out_head >= c.out.len {
        c.out.clear();
        c.out_head = 0;
    }
    return d;
}

// A record at the next sequence number of an epoch: in plaintext at 0,
// under the write keys at 1.
fn dtls_put_record(c: DtlsConn&, d: u8[>..]&, ctype: u8, epoch: u16, payload: const u8[:]) {
    let e: i64 = epoch;
    let seq = c.write_seq[e];
    c.write_seq[e]++;
    if epoch == 0 { dtls_plain_record(d, ctype, DTLS_VERSION, 0, seq, payload); }
    else { dtls_seal_record(d, c.wkeys, ctype, epoch, seq, payload); }
}

fn dtls_flight_add(c: DtlsConn&, kind: u8, epoch: u16, m: const u8[:]) {
    assert(c.flight.len + 4 + m.len <= c.flight.cap);
    c.flight.push(kind);
    c.flight.push(epoch as! u8);
    c.flight.push((m.len >> 8) as! u8);
    c.flight.push(m.len as! u8);
    c.flight.append(m);
}

// A handshake message into the flight and the transcript, at the next
// message_seq.
fn dtls_add_hs(c: DtlsConn&, ty: u8, body: const u8[:], epoch: u16) {
    let m = dtls_hs_message(ty, c.send_seq, body);
    c.send_seq++;
    dtls_log_add(c.log, m);
    dtls_flight_add(c, 0, epoch, m);
}

fn dtls_add_ccs(c: DtlsConn&) {
    let none: u8[0] = [];
    dtls_flight_add(c, 1, 0, none);
    c.write_epoch = 1;
}

// Sends the flight: each message in fragments that fit the MTU, records
// packed into datagrams, none split across two. Every (re)transmission
// takes new record sequence numbers.
fn dtls_send_flight(c: DtlsConn&) {
    var d: u8[>..] = [];
    var at = 0;
    while at < c.flight.len {
        let kind = c.flight[at];
        let epoch: u16 = c.flight[at + 1];
        let n = (c.flight[at + 2] as i64) << 8 | c.flight[at + 3];
        let m = c.flight[at + 4..at + 4 + n];
        at += 4 + n;
        let over = DTLS_HEADER_LEN + (if epoch == 0 { 0 } else { dtls_overhead(c.wkeys) });
        if kind == 1 {
            if d.len > 0 && d.len + over + 1 > c.cfg.mtu { dtls_queue(c, d); d.clear(); }
            let one: u8[1] = [1];
            dtls_put_record(c, d, tls::CT_CHANGE_CIPHER_SPEC, epoch, one);
            continue;
        }
        let total = n - DTLS_HS_HEADER_LEN;
        var off = 0;
        loop {
            var room = c.cfg.mtu - d.len - over - DTLS_HS_HEADER_LEN;
            // A fragment too small to be worth a record starts a new datagram.
            if d.len > 0 && room < ::min(total - off, 128) {
                dtls_queue(c, d);
                d.clear();
                room = c.cfg.mtu - over - DTLS_HS_HEADER_LEN;
            }
            let k = ::min(total - off, ::max(room, 1));
            var frag: u8[>..] = [];
            frag.push(m[0]);
            dtls_put_u24(frag, total);
            frag.push(m[4]);
            frag.push(m[5]);
            dtls_put_u24(frag, off);
            dtls_put_u24(frag, k);
            frag.append(m[DTLS_HS_HEADER_LEN + off..DTLS_HS_HEADER_LEN + off + k]);
            dtls_put_record(c, d, tls::CT_HANDSHAKE, epoch, frag);
            off += k;
            if off >= total { break; }
        }
    }
    dtls_queue(c, d);
}

// Sends a new flight, and arms the timer when a reply is awaited (every
// flight but the server's last).
fn dtls_start_flight(c: DtlsConn&, awaits_reply: bool) {
    dtls_send_flight(c);
    c.rtx_interval = c.cfg.flight_interval;
    c.rtx_at = if awaits_reply { c.now + c.rtx_interval } else { 0 };
}

// --- Failing and closing -------------------------------------------------------------

fn dtls_send_alert(c: DtlsConn&, level: u8, desc: u8) {
    var d: u8[>..] = [];
    let a: u8[2] = [level, desc];
    dtls_put_record(c, d, tls::CT_ALERT, c.write_epoch, a);
    dtls_queue(c, d);
}

// Forgets the secrets: the connection can send and receive no more.
fn dtls_wipe(c: DtlsConn&) {
    bignum::ct_zeroize(c.master);
    bignum::ct_zeroize(c.ecdh_sk);
    dtls_wipe_keys(c.wkeys);
    dtls_wipe_keys(c.rkeys);
    c.has_wkeys = false;
    c.has_rkeys = false;
    c.rtx_at = 0;
    c.early.clear();
}

// Fails the connection with a fatal alert, sent at the epoch written now.
// -1, for the handlers to return.
fn dtls_fail(c: DtlsConn&, desc: u8) -> i64 {
    if c.state == DTLS_FAILED || c.state == DTLS_CLOSED { return -1; }
    dtls_send_alert(c, tls::ALERT_FATAL, desc);
    c.alert = desc;
    c.state = DTLS_FAILED;
    c.app.clear();
    c.app_head = 0;
    dtls_wipe(c);
    return -1;
}

// Sends close_notify; the connection sends nothing more.
fn dtls_close(c: DtlsConn&) {
    if c.state == DTLS_CONNECTED && !c.close_sent {
        dtls_send_alert(c, tls::ALERT_WARNING, tls::ALERT_CLOSE_NOTIFY);
        c.close_sent = true;
    }
    if c.state == DTLS_CONNECTED || c.state == DTLS_HANDSHAKING {
        c.state = DTLS_CLOSED;
        dtls_wipe(c);
    }
}

// --- Application data ---------------------------------------------------------------

// Sends data as one record in one datagram (at most 16384 bytes; more
// than the MTU leaves it to IP to fragment); false when not connected,
// too long, or the queue is full.
fn dtls_send(c: DtlsConn&, data: const u8[:]) -> bool {
    if c.state != DTLS_CONNECTED || data.len > DTLS_MAX_PLAINTEXT { return false; }
    if c.write_seq[1] >= DTLS_MAX_SEQ { dtls_close(c); return false; }
    var d: u8[>..] = [];
    dtls_put_record(c, d, tls::CT_APPLICATION_DATA, 1, data);
    return dtls_queue(c, d);
}

// The next record of application data received, and true; false when
// there is none (or the handshake is not done).
fn dtls_read(c: DtlsConn&) -> u8[>..], bool {
    var d: u8[>..] = [];
    if c.state == DTLS_HANDSHAKING || c.app_head >= c.app.len { return d, false; }
    let n = (c.app[c.app_head] as i64) << 8 | c.app[c.app_head + 1];
    d.append(c.app[c.app_head + 2..c.app_head + 2 + n]);
    c.app_head += 2 + n;
    if c.app_head >= c.app.len {
        c.app.clear();
        c.app_head = 0;
    }
    return d, true;
}

fn dtls_app_in(c: DtlsConn&, data: const u8[:]) {
    if c.app.len + 2 + data.len > c.app.cap && c.app_head > 0 {
        let n = c.app.len - c.app_head;
        for i in n { c.app[i] = c.app[c.app_head + i]; }
        c.app.resize(n);
        c.app_head = 0;
    }
    if c.app.len + 2 + data.len > c.app.cap { return; }        // full: dropped, as a socket would
    c.app.push((data.len >> 8) as! u8);
    c.app.push(data.len as! u8);
    c.app.append(data);
}

// --- Timers --------------------------------------------------------------------------

// When the connection next wants dtls_on_timeout: the retransmission
// timer, or the end of the handshake's time; 0 for never.
fn dtls_next_timeout(c: const DtlsConn&) -> i64 {
    if c.state == DTLS_FAILED || c.state == DTLS_CLOSED { return 0; }
    var t = c.rtx_at;
    if c.state == DTLS_HANDSHAKING && c.cfg.handshake_timeout > 0 {
        let end = c.started + c.cfg.handshake_timeout;
        if t == 0 || end < t { t = end; }
    }
    return t;
}

fn dtls_on_timeout(c: DtlsConn&, now: i64) {
    c.now = now;
    if c.state == DTLS_FAILED || c.state == DTLS_CLOSED { return; }
    if c.state == DTLS_HANDSHAKING && c.cfg.handshake_timeout > 0 && now >= c.started + c.cfg.handshake_timeout {
        c.timed_out = true;
        c.state = DTLS_FAILED;
        dtls_wipe(c);
        return;
    }
    if c.rtx_at != 0 && now >= c.rtx_at {
        dtls_send_flight(c);
        c.rtx_interval = ::min(2 * c.rtx_interval, c.cfg.max_flight_interval);
        c.rtx_at = now + c.rtx_interval;
    }
}

// --- Datagrams in --------------------------------------------------------------------

// A datagram from the peer: each record in it opened and handled.
// Records that are malformed, replayed, of an epoch not known yet (kept
// until it is) or that fail to open are dropped without a word.
fn dtls_recv(c: DtlsConn&, d: const u8[:], now: i64) {
    c.now = now;
    c.dup_resent = false;
    dtls_records_in(c, d);
    // Records of epoch 1 that came before its keys, now that they are here.
    if c.early_ready && c.has_rkeys && c.early.len > 0 && (c.state == DTLS_HANDSHAKING || c.state == DTLS_CONNECTED) {
        var e: u8[>..] = [];
        e.append(c.early);
        c.early.clear();
        dtls_records_in(c, e);
    }
}

fn dtls_records_in(c: DtlsConn&, d: const u8[:]) {
    var at = 0;
    while at < d.len {
        if c.state == DTLS_FAILED || c.state == DTLS_CLOSED { return; }
        let h, ok = dtls_read_header(d, at);
        if !ok { return; }
        let rec = d[at..at + DTLS_HEADER_LEN + h.len];
        at += DTLS_HEADER_LEN + h.len;
        dtls_record_in(c, h, rec);
    }
}

fn dtls_record_in(c: DtlsConn&, h: const DtlsHeader&, rec: const u8[:]) {
    let w = ::max(1, ::min(c.cfg.replay_window, 64));
    c.rec_seq = h.seq;
    if h.epoch == 0 {
        if !dtls_replay_fresh(c.replay[0], h.seq, w) { return; }
        dtls_replay_mark(c.replay[0], h.seq);
        dtls_content_in(c, h.ctype, 0, rec[DTLS_HEADER_LEN..]);
    } else if h.epoch == 1 {
        if !c.has_rkeys {
            if c.early.len + rec.len <= c.early.cap { c.early.append(rec); }
            return;
        }
        if !dtls_replay_fresh(c.replay[1], h.seq, w) { return; }
        let p, ok = dtls_open_record(c.rkeys, h, rec);
        if !ok { return; }
        dtls_replay_mark(c.replay[1], h.seq);
        dtls_content_in(c, h.ctype, 1, p);
    }
}

fn dtls_content_in(c: DtlsConn&, ctype: u8, epoch: u16, p: const u8[:]) {
    if ctype == tls::CT_HANDSHAKE {
        dtls_handshake_in(c, epoch, p);
    } else if ctype == tls::CT_ALERT {
        dtls_alert_in(c, epoch, p);
    } else if ctype == tls::CT_APPLICATION_DATA {
        if epoch == 1 && (c.state == DTLS_CONNECTED || c.state == DTLS_HANDSHAKING) { dtls_app_in(c, p); }
    } else if ctype == tls::CT_CHANGE_CIPHER_SPEC {
        // The epoch of each record says which keys it is under; the
        // message itself only has to be well formed.
        if p.len != 1 || p[0] != 1 { let r = dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    }
}

// An alert: close_notify closes (answered with one), a fatal alert fails
// the connection, warnings are ignored. Once the peer has written under
// keys, alerts in plaintext are ignored: anyone could have sent them.
fn dtls_alert_in(c: DtlsConn&, epoch: u16, p: const u8[:]) {
    if p.len != 2 || (epoch == 0 && c.replay[1].any) { return; }
    if p[1] == tls::ALERT_CLOSE_NOTIFY {
        if c.state == DTLS_CONNECTED && !c.close_sent {
            dtls_send_alert(c, tls::ALERT_WARNING, tls::ALERT_CLOSE_NOTIFY);
            c.close_sent = true;
        }
        c.state = DTLS_CLOSED;
        dtls_wipe(c);
        return;
    }
    if p[0] == tls::ALERT_FATAL {
        c.alert = p[1];
        c.alert_received = true;
        c.state = DTLS_FAILED;
        c.app.clear();
        c.app_head = 0;
        dtls_wipe(c);
    }
}

// The fragments of a handshake record.
fn dtls_handshake_in(c: DtlsConn&, epoch: u16, p: const u8[:]) {
    var at = 0;
    while at < p.len {
        if c.state == DTLS_FAILED || c.state == DTLS_CLOSED { return; }
        let f, ok = dtls_read_frag(p, at);
        if !ok { return; }
        let data = p[at + DTLS_HS_HEADER_LEN..at + DTLS_HS_HEADER_LEN + f.flen];
        at += DTLS_HS_HEADER_LEN + f.flen;
        dtls_fragment_in(c, f, epoch, data);
    }
}

// The peer sent again a message already handled: it is retransmitting its
// last flight, having missed ours, which goes again (§4.2.4), once for
// all it sends at once. A client whose handshake is done has nothing to
// answer: its last flight was received, or the server could not have
// finished.
fn dtls_peer_retransmits(c: DtlsConn&) {
    if c.dup_resent || c.flight.len == 0 || (!c.is_server && c.state == DTLS_CONNECTED) { return; }
    if c.dup_resent_at != 0 && c.now - c.dup_resent_at < c.cfg.flight_interval / 10 { return; }
    c.dup_resent = true;
    c.dup_resent_at = ::max(c.now, 1);        // 0 would read as never
    dtls_send_flight(c);
}

fn dtls_fragment_in(c: DtlsConn&, f: const DtlsFrag&, epoch: u16, data: const u8[:]) {
    if c.state != DTLS_HANDSHAKING && c.state != DTLS_CONNECTED { return; }
    // A server takes nothing but a ClientHello until one has a good cookie;
    // one cut in fragments (by a small MTU) is put together first.
    if c.is_server && c.hs == DTLS_SV_WAIT_HELLO {
        if f.ty != tls::HS_CLIENT_HELLO || epoch != 0 { return; }
        if f.off == 0 && f.flen == f.len {
            let r = dtls_server_client_hello(c, f, data);
            return;
        }
        let k = f.seq % DTLS_SLOTS;
        if c.slots[k].used && c.slots[k].seq != f.seq { c.slots[k].used = false; }
        if !dtls_slot_add(c.slots[k], f, epoch, data) || !dtls_slot_complete(c.slots[k]) { return; }
        c.slots[k].used = false;
        let whole = DtlsFrag { ty: f.ty, len: f.len, seq: f.seq, off: 0, flen: f.len };
        var body: u8[>..] = [];
        body.append(c.slots[k].body[..f.len]);
        let r = dtls_server_client_hello(c, whole, body);
        return;
    }
    if f.seq < c.recv_seq {
        dtls_peer_retransmits(c);
        return;
    }
    if f.seq >= c.recv_seq + DTLS_SLOTS || c.state != DTLS_HANDSHAKING { return; }
    let k = f.seq % DTLS_SLOTS;
    if c.slots[k].used && c.slots[k].seq != f.seq { c.slots[k].used = false; }
    if !dtls_slot_add(c.slots[k], f, epoch, data) { return; }
    // The messages now whole, in order.
    loop {
        let j = c.recv_seq % DTLS_SLOTS;
        if c.state != DTLS_HANDSHAKING || c.slots[j].seq != c.recv_seq || !dtls_slot_complete(c.slots[j]) { break; }
        let m = dtls_hs_message(c.slots[j].ty, c.recv_seq, c.slots[j].body[..c.slots[j].len]);
        let ep = c.slots[j].epoch;
        c.slots[j].used = false;
        c.recv_seq++;
        let r = dtls_message_in(c, m, ep);
    }
}

// A whole handshake message, in its turn: Finished under the keys,
// everything else in plaintext.
fn dtls_message_in(c: DtlsConn&, m: const u8[:], epoch: u16) -> i64 {
    let t = m[0];
    let want_epoch: u16 = if t == tls::HS_FINISHED { 1 } else { 0 };
    if epoch != want_epoch { return dtls_fail(c, tls::ALERT_UNEXPECTED_MESSAGE); }
    if c.is_server {
        if c.hs == DTLS_SV_WAIT_CERT && t == tls::HS_CERTIFICATE { return dtls_server_certificate(c, m); }
        if c.hs == DTLS_SV_WAIT_CKE && t == tls::HS_CLIENT_KEY_EXCHANGE { return dtls_server_key_exchange(c, m); }
        if c.hs == DTLS_SV_WAIT_CV && t == tls::HS_CERTIFICATE_VERIFY { return dtls_server_certificate_verify(c, m); }
        if c.hs == DTLS_SV_WAIT_FINISHED && t == tls::HS_FINISHED { return dtls_server_finished(c, m); }
    } else {
        if c.hs == DTLS_CL_WAIT_HELLO && t == DTLS_HS_HELLO_VERIFY_REQUEST { return dtls_client_hello_verify(c, m); }
        if c.hs == DTLS_CL_WAIT_HELLO && t == tls::HS_SERVER_HELLO { return dtls_client_server_hello(c, m); }
        if c.hs == DTLS_CL_WAIT_CERT && t == tls::HS_CERTIFICATE { return dtls_client_certificate(c, m); }
        if c.hs == DTLS_CL_WAIT_SKE && t == tls::HS_SERVER_KEY_EXCHANGE { return dtls_client_key_exchange_in(c, m); }
        if c.hs == DTLS_CL_WAIT_CR_SHD && t == tls::HS_CERTIFICATE_REQUEST { return dtls_client_certificate_request(c, m); }
        if (c.hs == DTLS_CL_WAIT_CR_SHD || c.hs == DTLS_CL_WAIT_SHD) && t == tls::HS_SERVER_HELLO_DONE {
            return dtls_client_server_hello_done(c, m);
        }
        if c.hs == DTLS_CL_WAIT_FINISHED && t == tls::HS_FINISHED { return dtls_client_finished(c, m); }
    }
    return dtls_fail(c, tls::ALERT_UNEXPECTED_MESSAGE);
}

// --- Keys -----------------------------------------------------------------------------

// The handshake messages so far, hashed (RFC 5246 §7.4.9). CertificateVerify
// signs them with its scheme's hash, known only once CertificateRequest
// has come, so all three hashes run from the first message.
struct DtlsLog { s256: bignum::Sha256, s384: bignum::Sha512, s512: bignum::Sha512 }

fn dtls_log() -> DtlsLog { DtlsLog { s256: bignum::sha256_init(), s384: bignum::sha384_init(), s512: bignum::sha512_init() } }

fn dtls_log_add(l: DtlsLog&, msg: const u8[:]) {
    bignum::sha256_update(l.s256, msg);
    bignum::sha512_update(l.s384, msg);
    bignum::sha512_update(l.s512, msg);
}

// The digest of the messages so far by SHA-256, -384 or -512.
fn dtls_log_digest(l: const DtlsLog&, hash: i64) -> u8[>..] {
    var out: u8[>..] = [];
    if hash == 256 {
        var c = l.s256;
        out.append(bignum::sha256_final(c));
    } else if hash == 384 {
        var c = l.s384;
        out.append(bignum::sha384_final(c));
    } else {
        assert(hash == 512);
        var c = l.s512;
        out.append(bignum::sha512_final(c));
    }
    return out;
}

// Whether got is the peer's Finished.verify_data, compared in constant time.
fn dtls_finished_ok(hash: i64, master: const u8[:], client: bool, th: const u8[:], got: const u8[:]) -> bool {
    let want = tls::finished12(hash, master, client, th);
    return got.len == want.len && bignum::ct_eq_bytes(want, got) == 1;
}

// A fresh ECDH key for the group; its public value.
fn dtls_make_ecdh(c: DtlsConn&, g: u16) -> u8[>..] {
    var out: u8[>..] = [];
    c.ecdh_sk.clear();
    if g == DTLS_GROUP_X25519 {
        var sk: u8[32] = [0; 32];
        assert(::random_bytes(sk));
        c.ecdh_sk.append(sk);
        out.append(bignum::x25519_base(sk));
        bignum::ct_zeroize(sk);
        return out;
    }
    let curve = if g == DTLS_GROUP_P256 { bignum::p256() } else { bignum::p384() };
    let sk, pk = bignum::ec_keygen(curve);
    c.ecdh_sk.append(sk);
    out.append(pk);
    return out;
}

// The length of a group's public value: X25519's 32 bytes, an
// uncompressed point's.
fn dtls_share_len(g: u16) -> i64 {
    if g == DTLS_GROUP_X25519 { return 32; }
    if g == DTLS_GROUP_P256 { return 65; }
    if g == DTLS_GROUP_P384 { return 97; }
    return -1;
}

fn dtls_ecdh_secret(c: const DtlsConn&, peer: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    if peer.len != dtls_share_len(c.group) { return out, false; }
    if c.group == DTLS_GROUP_X25519 {
        let s, ok = bignum::x25519_shared(c.ecdh_sk, peer);
        out.append(s);
        return out, ok;
    }
    let curve = if c.group == DTLS_GROUP_P256 { bignum::p256() } else { bignum::p384() };
    let s, ok = bignum::ecdh_shared(curve, c.ecdh_sk, peer);
    out.append(s);
    return out, ok;
}

// The master secret from the premaster secret: the extended one over the
// transcript through ClientKeyExchange (RFC 7627 §4), or the old one; then
// both directions' keys, the epoch 1 a side writes and reads.
fn dtls_derive_keys(c: DtlsConn&, pms: const u8[:]) {
    let session_hash = dtls_log_digest(c.log, c.suite.hash);
    let ms = tls::master_secret12(c.suite.hash, pms, c.ems, session_hash, c.client_random, c.server_random);
    c.master.clear();
    c.master.append(ms);
    let kb = tls::key_block12(c.suite, c.master, c.client_random, c.server_random);
    let kl = c.suite.key_len;
    let il = (kb.len - 2 * kl) / 2;
    let ck = dtls_keys(c.suite.aead, kb[..kl], kb[2 * kl..2 * kl + il]);
    let sk = dtls_keys(c.suite.aead, kb[kl..2 * kl], kb[2 * kl + il..]);
    if c.is_server { c.wkeys = sk; c.rkeys = ck; } else { c.wkeys = ck; c.rkeys = sk; }
    c.has_wkeys = true;
    c.has_rkeys = true;
    c.early_ready = true;
}

// --- Signatures -----------------------------------------------------------------------

// A scheme's algorithm, hash and PSS salt length; false for one not
// offered.
fn dtls_scheme_alg(s: i64) -> i64, i64, i64, bool {
    if s == 0x0403 { return x509::SIG_ECDSA, 256, 0, true; }
    if s == 0x0503 { return x509::SIG_ECDSA, 384, 0, true; }
    if s == 0x0603 { return x509::SIG_ECDSA, 512, 0, true; }
    if s == 0x0804 { return x509::SIG_RSA_PSS, 256, 32, true; }
    if s == 0x0805 { return x509::SIG_RSA_PSS, 384, 48, true; }
    if s == 0x0806 { return x509::SIG_RSA_PSS, 512, 64, true; }
    if s == 0x0401 { return x509::SIG_RSA_PKCS1, 256, 0, true; }
    if s == 0x0501 { return x509::SIG_RSA_PKCS1, 384, 0, true; }
    if s == 0x0601 { return x509::SIG_RSA_PKCS1, 512, 0, true; }
    return 0, 0, 0, false;
}

// Whether a scheme suits a key of a kind: ECDSA's for EC keys, whatever
// the curve (TLS 1.2), RSA's for RSA ones.
fn dtls_scheme_fits(kind: i64, s: i64) -> bool {
    let alg, h, salt, ok = dtls_scheme_alg(s);
    if !ok { return false; }
    if alg == x509::SIG_ECDSA { return kind == x509::KEY_EC_P256 || kind == x509::KEY_EC_P384 || kind == x509::KEY_EC_P521; }
    return kind == x509::KEY_RSA;
}

// The scheme this side signs with: the first in the peer's list that
// suits its key; 0 for none.
fn dtls_pick_scheme(c: const DtlsConn&) -> u16 {
    for s in c.peer_schemes { if dtls_scheme_fits(c.cfg.certificate.key.kind, s) { return s; } }
    return 0;
}

// Signs data (hashed with the scheme's hash) with this side's key.
fn dtls_sign(c: const DtlsConn&, scheme: u16, digest: const u8[:]) -> u8[>..], bool {
    let alg, h, salt, ok = dtls_scheme_alg(scheme);
    var none: u8[>..] = [];
    if !ok { return none, false; }
    let sig, oks = x509::sign_digest(c.cfg.certificate.key, alg, h, digest);
    return sig, oks;
}

// Whether sig over a digest made by the scheme's hash is the peer
// certificate's.
fn dtls_verify(c: const DtlsConn&, scheme: i64, digest: const u8[:], sig: const u8[:]) -> bool {
    let alg, h, salt, ok = dtls_scheme_alg(scheme);
    if !ok { return false; }
    let leaf, e = x509::parse(c.peer_cert);
    if e != x509::OK || !dtls_scheme_fits(leaf.key_type, scheme) { return false; }
    return x509::verify_digest(leaf, alg, h, salt, digest, sig) == x509::OK;
}

// --- Certificates ---------------------------------------------------------------------

fn dtls_certificate_body(c: const DtlsConn&, send: bool) -> u8[>..] {
    var b: u8[>..] = [];
    let list = dtls_begin_vec(b, 3);
    if send && c.cfg.certificate.der.len > 0 {
        dtls_put_u24(b, c.cfg.certificate.der.len);
        b.append(c.cfg.certificate.der);
    }
    dtls_end_vec(b, list, 3);
    return b;
}

// The peer's Certificate: its leaf kept (the rest of a chain is not
// looked at), and checked against the fingerprint the configuration
// holds. 0 for a certificate, 1 for none, -1 after failing.
fn dtls_peer_certificate_in(c: DtlsConn&, m: const u8[:]) -> i64 {
    var r = DtlsRd { pos: DTLS_HS_HEADER_LEN, end: m.len, bad: false };
    var list = dtls_get_vec(r, m, 3);
    if !dtls_done(r) { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    if list.pos == list.end { return 1; }
    let leaf = dtls_get_vec(list, m, 3);
    while !list.bad && list.pos < list.end { let more = dtls_get_vec(list, m, 3); }
    if list.bad || leaf.end == leaf.pos { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    if leaf.end - leaf.pos > c.peer_cert.cap { return dtls_fail(c, tls::ALERT_BAD_CERTIFICATE); }
    c.peer_cert.clear();
    c.peer_cert.append(m[leaf.pos..leaf.end]);
    let cert, e = x509::parse(c.peer_cert);
    if e != x509::OK { return dtls_fail(c, tls::ALERT_BAD_CERTIFICATE); }
    if c.cfg.remote_fingerprint.len > 0 && !dtls_fingerprint_matches(c.peer_cert, c.cfg.remote_fingerprint) {
        return dtls_fail(c, tls::ALERT_BAD_CERTIFICATE);
    }
    return 0;
}

// --- The client ------------------------------------------------------------------------

// The ClientHello, with the cookie the server last gave (none at first),
// as the whole of a new flight.
fn dtls_send_client_hello(c: DtlsConn&) {
    var b: u8[>..] = [];
    dtls_put_u16(b, DTLS_VERSION);
    b.append(c.client_random);
    b.push(0);                                          // no session ID
    b.push(c.cookie.len as! u8);
    b.append(c.cookie);
    let sl = dtls_begin_vec(b, 2);
    for s in c.cfg.suites { dtls_put_u16(b, s); }
    dtls_end_vec(b, sl, 2);
    b.push(1);
    b.push(0);                                          // no compression
    let exts = dtls_begin_vec(b, 2);
    // supported_groups, ec_point_formats, signature_algorithms
    dtls_put_u16(b, DTLS_EXT_SUPPORTED_GROUPS);
    let g = dtls_begin_vec(b, 2);
    let gl = dtls_begin_vec(b, 2);
    for x in c.cfg.groups { dtls_put_u16(b, x); }
    dtls_end_vec(b, gl, 2);
    dtls_end_vec(b, g, 2);
    dtls_put_u16(b, DTLS_EXT_EC_POINT_FORMATS);
    dtls_put_u16(b, 2);
    b.push(1);
    b.push(0);                                          // uncompressed
    dtls_put_u16(b, DTLS_EXT_SIGNATURE_ALGORITHMS);
    let sa = dtls_begin_vec(b, 2);
    let sal = dtls_begin_vec(b, 2);
    for s in DTLS_SCHEMES { dtls_put_u16(b, s); }
    dtls_end_vec(b, sal, 2);
    dtls_end_vec(b, sa, 2);
    if c.cfg.srtp_profiles.len > 0 {
        dtls_put_u16(b, DTLS_EXT_USE_SRTP);
        let us = dtls_begin_vec(b, 2);
        let pl = dtls_begin_vec(b, 2);
        for p in c.cfg.srtp_profiles { dtls_put_u16(b, p); }
        dtls_end_vec(b, pl, 2);
        b.push(0);                                      // no MKI
        dtls_end_vec(b, us, 2);
    }
    if c.cfg.extended_master_secret != DTLS_EMS_DISABLE {
        dtls_put_u16(b, DTLS_EXT_EXTENDED_MASTER_SECRET);
        dtls_put_u16(b, 0);
    }
    dtls_put_u16(b, DTLS_EXT_RENEGOTIATION_INFO);
    dtls_put_u16(b, 1);
    b.push(0);
    dtls_end_vec(b, exts, 2);
    let m = dtls_hs_message(tls::HS_CLIENT_HELLO, c.send_seq, b);
    c.send_seq++;
    c.ch.clear();
    c.ch.append(m);
    c.flight.clear();
    dtls_flight_add(c, 0, 0, m);
    dtls_start_flight(c, true);
}

// HelloVerifyRequest: the ClientHello again, with the cookie. The server
// keeps no state, so its record numbers start over.
fn dtls_client_hello_verify(c: DtlsConn&, m: const u8[:]) -> i64 {
    var r = DtlsRd { pos: DTLS_HS_HEADER_LEN, end: m.len, bad: false };
    let ver = dtls_get_u16(r, m);
    let cookie = dtls_get_vec(r, m, 1);
    if !dtls_done(r) { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    if ver != DTLS_VERSION && ver != DTLS_VERSION_10 { return dtls_fail(c, tls::ALERT_PROTOCOL_VERSION); }
    c.hvr_count++;
    if c.hvr_count > 4 || cookie.end == cookie.pos { return dtls_fail(c, tls::ALERT_UNEXPECTED_MESSAGE); }
    c.cookie.clear();
    c.cookie.append(m[cookie.pos..cookie.end]);
    c.replay[0] = dtls_replay();
    dtls_send_client_hello(c);
    return 0;
}

fn dtls_offered(list: const u16[:], v: i64) -> bool {
    for x in list { if x == v { return true; } }
    return false;
}

// ServerHello: a suite and extensions the client offered. The transcript
// starts here, with the ClientHello it answers (§4.2.6: not the first,
// cookieless one, nor HelloVerifyRequest).
fn dtls_client_server_hello(c: DtlsConn&, m: const u8[:]) -> i64 {
    var r = DtlsRd { pos: DTLS_HS_HEADER_LEN, end: m.len, bad: false };
    let ver = dtls_get_u16(r, m);
    let random = dtls_get_bytes(r, 32);
    let sid = dtls_get_vec(r, m, 1);
    let suite_id = dtls_get_u16(r, m);
    let comp = dtls_get_u8(r, m);
    var exts = dtls_empty_rd();
    if r.pos < r.end { exts = dtls_get_vec(r, m, 2); }
    if !dtls_done(r) || sid.end - sid.pos > 32 { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    if ver != DTLS_VERSION { return dtls_fail(c, tls::ALERT_PROTOCOL_VERSION); }
    let s, oks = tls::suite(suite_id as! u16);
    if !oks || !dtls_offered(c.cfg.suites, suite_id) || comp != 0 { return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER); }
    var ems = false;
    var profile: i64 = 0;
    var seen: i64[..16] = [];
    while exts.pos < exts.end {
        let ty = dtls_get_u16(exts, m);
        var e = dtls_get_vec(exts, m, 2);
        if exts.bad { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
        for x in seen { if x == ty { return dtls_fail(c, tls::ALERT_DECODE_ERROR); } }
        if seen.len < seen.cap { seen.push(ty); }
        if ty == DTLS_EXT_RENEGOTIATION_INFO {
            let rc = dtls_get_vec(e, m, 1);
            if rc.end != rc.pos { return dtls_fail(c, tls::ALERT_HANDSHAKE_FAILURE); }
            c.secure_reneg = true;
        } else if ty == DTLS_EXT_EXTENDED_MASTER_SECRET {
            if c.cfg.extended_master_secret == DTLS_EMS_DISABLE { return dtls_fail(c, DTLS_ALERT_UNSUPPORTED_EXTENSION); }
            ems = true;
        } else if ty == DTLS_EXT_EC_POINT_FORMATS {
            let pf = dtls_get_vec(e, m, 1);
        } else if ty == DTLS_EXT_USE_SRTP {
            // One profile of those offered, and no MKI.
            let pl = dtls_get_vec(e, m, 2);
            let mki = dtls_get_vec(e, m, 1);
            if pl.end - pl.pos != 2 || mki.end != mki.pos || c.cfg.srtp_profiles.len == 0 {
                return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER);
            }
            profile = (m[pl.pos] as i64) << 8 | m[pl.pos + 1];
            if !dtls_offered(c.cfg.srtp_profiles, profile) { return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER); }
        } else {
            return dtls_fail(c, DTLS_ALERT_UNSUPPORTED_EXTENSION);
        }
        if !dtls_done(e) { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    }
    if c.cfg.extended_master_secret == DTLS_EMS_REQUIRE && !ems { return dtls_fail(c, DTLS_ALERT_INSUFFICIENT_SECURITY); }
    // Offering use_srtp, WebRTC needs it (as pion's client refuses).
    if c.cfg.srtp_profiles.len > 0 && profile == 0 { return dtls_fail(c, DTLS_ALERT_INSUFFICIENT_SECURITY); }
    c.suite = s;
    c.ems = ems;
    c.srtp_profile = profile as! u16;
    for i in 32 { c.server_random[i] = m[random.pos + i]; }
    c.log = dtls_log();
    dtls_log_add(c.log, c.ch);
    dtls_log_add(c.log, m);
    // The ClientHello's timer stops: the server's flight goes on under its own.
    c.rtx_at = 0;
    c.hs = DTLS_CL_WAIT_CERT;
    return 0;
}

fn dtls_client_certificate(c: DtlsConn&, m: const u8[:]) -> i64 {
    let r = dtls_peer_certificate_in(c, m);
    if r < 0 { return r; }
    if r == 1 { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    let cert, e = x509::parse(c.peer_cert);
    let k = cert.key_type;
    if k != x509::KEY_EC_P256 && k != x509::KEY_EC_P384 && k != x509::KEY_EC_P521 {
        return dtls_fail(c, 43);                        // unsupported_certificate: the suites are ECDSA's
    }
    dtls_log_add(c.log, m);
    c.hs = DTLS_CL_WAIT_SKE;
    return 0;
}

// ServerKeyExchange (RFC 8422 §5.4): a group the client offered and the
// server's share, signed with both randoms.
fn dtls_client_key_exchange_in(c: DtlsConn&, m: const u8[:]) -> i64 {
    var r = DtlsRd { pos: DTLS_HS_HEADER_LEN, end: m.len, bad: false };
    let curve_type = dtls_get_u8(r, m);
    let group = dtls_get_u16(r, m);
    let point = dtls_get_vec(r, m, 1);
    let params_end = r.pos;
    let scheme = dtls_get_u16(r, m);
    let sig = dtls_get_vec(r, m, 2);
    if !dtls_done(r) { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    if curve_type != 3 || !dtls_offered(c.cfg.groups, group) || point.end - point.pos != dtls_share_len(group as! u16) {
        return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER);
    }
    if !dtls_offered(DTLS_SCHEMES, scheme) { return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER); }
    var signed: u8[>..] = [];
    signed.append(c.client_random);
    signed.append(c.server_random);
    signed.append(m[DTLS_HS_HEADER_LEN..params_end]);
    let alg, h, salt, oka = dtls_scheme_alg(scheme);
    if !dtls_verify(c, scheme, bignum::hash_bits(h, signed), m[sig.pos..sig.end]) { return dtls_fail(c, tls::ALERT_DECRYPT_ERROR); }
    c.group = group as! u16;
    c.peer_share.clear();
    c.peer_share.append(m[point.pos..point.end]);
    dtls_log_add(c.log, m);
    c.hs = DTLS_CL_WAIT_CR_SHD;
    return 0;
}

// CertificateRequest: the schemes the server takes. The certificate types
// and CA names are not looked at: WebRTC's certificate is the one there is.
fn dtls_client_certificate_request(c: DtlsConn&, m: const u8[:]) -> i64 {
    var r = DtlsRd { pos: DTLS_HS_HEADER_LEN, end: m.len, bad: false };
    let types = dtls_get_vec(r, m, 1);
    var sl = dtls_get_vec(r, m, 2);
    let cas = dtls_get_vec(r, m, 2);
    if !dtls_done(r) || sl.end == sl.pos || (sl.end - sl.pos) % 2 != 0 { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    c.peer_schemes.clear();
    while sl.pos < sl.end {
        let v = dtls_get_u16(sl, m);
        if c.peer_schemes.len < c.peer_schemes.cap { c.peer_schemes.push(v as! u16); }
    }
    c.cert_requested = true;
    dtls_log_add(c.log, m);
    c.hs = DTLS_CL_WAIT_SHD;
    return 0;
}

// ServerHelloDone, and the client's flight: [Certificate],
// ClientKeyExchange, [CertificateVerify], change_cipher_spec, Finished.
fn dtls_client_server_hello_done(c: DtlsConn&, m: const u8[:]) -> i64 {
    if m.len != DTLS_HS_HEADER_LEN { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    dtls_log_add(c.log, m);
    c.flight.clear();
    var scheme: u16 = 0;
    if c.cert_requested {
        scheme = dtls_pick_scheme(c);
        dtls_add_hs(c, tls::HS_CERTIFICATE, dtls_certificate_body(c, scheme != 0), 0);
    }
    let mine = dtls_make_ecdh(c, c.group);
    let pms, ok = dtls_ecdh_secret(c, c.peer_share);
    if !ok { return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER); }
    var cke: u8[>..] = [];
    cke.push(mine.len as! u8);
    cke.append(mine);
    dtls_add_hs(c, tls::HS_CLIENT_KEY_EXCHANGE, cke, 0);
    dtls_derive_keys(c, pms);
    if scheme != 0 {
        let alg, h, salt, oka = dtls_scheme_alg(scheme);
        let sig, oks = dtls_sign(c, scheme, dtls_log_digest(c.log, h));
        if !oks { return dtls_fail(c, tls::ALERT_INTERNAL_ERROR); }
        var cv: u8[>..] = [];
        dtls_put_u16(cv, scheme);
        dtls_put_u16(cv, sig.len);
        cv.append(sig);
        dtls_add_hs(c, tls::HS_CERTIFICATE_VERIFY, cv, 0);
    }
    dtls_add_ccs(c);
    let fin = tls::finished12(c.suite.hash, c.master, true, dtls_log_digest(c.log, c.suite.hash));
    dtls_add_hs(c, tls::HS_FINISHED, fin, 1);
    dtls_start_flight(c, true);
    c.hs = DTLS_CL_WAIT_FINISHED;
    return 0;
}

fn dtls_client_finished(c: DtlsConn&, m: const u8[:]) -> i64 {
    if m.len - DTLS_HS_HEADER_LEN != 12 { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    if !dtls_finished_ok(c.suite.hash, c.master, false, dtls_log_digest(c.log, c.suite.hash), m[DTLS_HS_HEADER_LEN..]) {
        return dtls_fail(c, tls::ALERT_DECRYPT_ERROR);
    }
    dtls_log_add(c.log, m);
    c.rtx_at = 0;
    c.hs = DTLS_HS_DONE;
    c.state = DTLS_CONNECTED;
    return 0;
}

// --- The server ------------------------------------------------------------------------

// A HelloVerifyRequest record answering a ClientHello: message_seq 0, the
// record numbered as the ClientHello's was (§4.2.1).
fn dtls_hello_verify_record(cookie: const u8[:], rec_seq: u64) -> u8[>..] {
    var b: u8[>..] = [];
    dtls_put_u16(b, DTLS_VERSION_10);
    b.push(cookie.len as! u8);
    b.append(cookie);
    let m = dtls_hs_message(DTLS_HS_HELLO_VERIFY_REQUEST, 0, b);
    var d: u8[>..] = [];
    dtls_plain_record(d, tls::CT_HANDSHAKE, DTLS_VERSION, 0, rec_seq, m);
    return d;
}

// For a server that keeps no state until a client proves its address
// (a listener): a datagram from addr is a ClientHello whose cookie
// verifies (accept: make the connection with dtls_server and give it
// the datagram), or one to answer with the HelloVerifyRequest returned,
// or neither (both empty and false). The ClientHello must come whole, in
// the datagram's first record; a connection (dtls_server) also puts one
// together from fragments.
fn dtls_hello_verify(cfg: const DtlsConfig&, addr: const u8[:], d: const u8[:]) -> u8[>..], bool {
    var none: u8[>..] = [];
    let h, ok = dtls_read_header(d, 0);
    if !ok || h.ctype != tls::CT_HANDSHAKE || h.epoch != 0 { return none, false; }
    let p = d[DTLS_HEADER_LEN..DTLS_HEADER_LEN + h.len];
    let f, okf = dtls_read_frag(p, 0);
    if !okf || f.ty != tls::HS_CLIENT_HELLO || f.off != 0 || f.flen != f.len { return none, false; }
    let body = p[DTLS_HS_HEADER_LEN..DTLS_HS_HEADER_LEN + f.flen];
    let hello, okh = dtls_parse_client_hello(body);
    if !okh { return none, false; }
    if cfg.skip_hello_verify || dtls_cookie_ok(cfg.cookie_secret, addr, body, hello) { return none, true; }
    return dtls_hello_verify_record(dtls_cookie(cfg.cookie_secret, addr, body, hello), h.seq), false;
}

// The server's pick from a list in the ClientHello: its first that the
// client offers; 0 for none.
fn dtls_pick(ours: const u16[:], m: const u8[:], theirs: DtlsRd) -> u16 {
    for x in ours { if dtls_in_u16_list(m, theirs, x) { return x; } }
    return 0;
}

// A whole ClientHello. Without a good cookie it gets a HelloVerifyRequest
// and nothing is kept. With one, the handshake starts: its message_seq
// and record number are where the server's own continue from, the
// parameters are chosen, and the server's flight goes out.
fn dtls_server_client_hello(c: DtlsConn&, f: const DtlsFrag&, body: const u8[:]) -> i64 {
    let h, okh = dtls_parse_client_hello(body);
    if !okh { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    // DTLS versions count down: 0xfefd (1.2) or below it is 1.2 or newer.
    if h.version > DTLS_VERSION { return dtls_fail(c, tls::ALERT_PROTOCOL_VERSION); }
    if !c.cfg.skip_hello_verify && !dtls_cookie_ok(c.cfg.cookie_secret, c.peer_addr, body, h) {
        if dtls_queue(c, dtls_hello_verify_record(dtls_cookie(c.cfg.cookie_secret, c.peer_addr, body, h), c.rec_seq)) {}
        return 0;
    }
    let m = dtls_hs_message(tls::HS_CLIENT_HELLO, f.seq, body);
    c.recv_seq = f.seq + 1;
    c.send_seq = f.seq;
    if c.rec_seq > c.write_seq[0] { c.write_seq[0] = c.rec_seq; }
    for i in 32 { c.client_random[i] = body[h.random.pos + i]; }
    // The suite, group, extended master secret, SRTP profile and the
    // scheme the server signs with.
    let suite_id = dtls_pick(c.cfg.suites, body, h.suites);
    var group: u16 = 0;
    if h.has_groups { group = dtls_pick(c.cfg.groups, body, h.groups); }
    else if dtls_offered(c.cfg.groups, DTLS_GROUP_P256) { group = DTLS_GROUP_P256; }
    var points_ok = !h.has_points;
    var pl = h.points;
    while pl.pos < pl.end { if dtls_get_u8(pl, body) == 0 { points_ok = true; } }
    if suite_id == 0 || group == 0 { return dtls_fail(c, tls::ALERT_HANDSHAKE_FAILURE); }
    if !points_ok { return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER); }
    if h.has_reneg && !h.reneg_empty { return dtls_fail(c, tls::ALERT_HANDSHAKE_FAILURE); }
    c.secure_reneg = h.has_reneg || dtls_in_u16_list(body, h.suites, DTLS_RENEGOTIATION_SCSV);
    if c.cfg.extended_master_secret == DTLS_EMS_REQUIRE && !h.ems { return dtls_fail(c, DTLS_ALERT_INSUFFICIENT_SECURITY); }
    c.ems = h.ems && c.cfg.extended_master_secret != DTLS_EMS_DISABLE;
    if c.cfg.srtp_profiles.len > 0 {
        var mki_ok = true;
        if h.has_srtp { mki_ok = h.srtp_mki.end == h.srtp_mki.pos; c.srtp_profile = dtls_pick(c.cfg.srtp_profiles, body, h.srtp); }
        if c.srtp_profile == 0 || !mki_ok { return dtls_fail(c, DTLS_ALERT_INSUFFICIENT_SECURITY); }
    }
    c.peer_schemes.clear();
    if h.has_schemes {
        var sl = h.schemes;
        while sl.pos < sl.end {
            let v = dtls_get_u16(sl, body);
            if c.peer_schemes.len < c.peer_schemes.cap { c.peer_schemes.push(v as! u16); }
        }
    } else {
        c.peer_schemes.push(0x0403);
    }
    let scheme = dtls_pick_scheme(c);
    if scheme == 0 { return dtls_fail(c, tls::ALERT_HANDSHAKE_FAILURE); }
    let s, oks = tls::suite(suite_id);
    c.suite = s;
    c.group = group;
    assert(::random_bytes(c.server_random));
    c.log = dtls_log();
    dtls_log_add(c.log, m);
    c.flight.clear();
    // ServerHello.
    var b: u8[>..] = [];
    dtls_put_u16(b, DTLS_VERSION);
    b.append(c.server_random);
    b.push(0);                                          // no session ID: nothing to resume
    dtls_put_u16(b, suite_id);
    b.push(0);
    let exts = dtls_begin_vec(b, 2);
    if c.secure_reneg {
        dtls_put_u16(b, DTLS_EXT_RENEGOTIATION_INFO);
        dtls_put_u16(b, 1);
        b.push(0);
    }
    if c.ems {
        dtls_put_u16(b, DTLS_EXT_EXTENDED_MASTER_SECRET);
        dtls_put_u16(b, 0);
    }
    if h.has_points {
        dtls_put_u16(b, DTLS_EXT_EC_POINT_FORMATS);
        dtls_put_u16(b, 2);
        b.push(1);
        b.push(0);
    }
    if c.srtp_profile != 0 {
        dtls_put_u16(b, DTLS_EXT_USE_SRTP);
        dtls_put_u16(b, 5);
        dtls_put_u16(b, 2);
        dtls_put_u16(b, c.srtp_profile);
        b.push(0);
    }
    dtls_end_vec(b, exts, 2);
    dtls_add_hs(c, tls::HS_SERVER_HELLO, b, 0);
    // Certificate, ServerKeyExchange.
    dtls_add_hs(c, tls::HS_CERTIFICATE, dtls_certificate_body(c, true), 0);
    let mine = dtls_make_ecdh(c, group);
    var ske: u8[>..] = [];
    ske.push(3);                                        // named_curve
    dtls_put_u16(ske, group);
    ske.push(mine.len as! u8);
    ske.append(mine);
    var signed: u8[>..] = [];
    signed.append(c.client_random);
    signed.append(c.server_random);
    signed.append(ske);
    let alg, hh, salt, oka = dtls_scheme_alg(scheme);
    let sig, oksig = dtls_sign(c, scheme, bignum::hash_bits(hh, signed));
    if !oksig { return dtls_fail(c, tls::ALERT_INTERNAL_ERROR); }
    dtls_put_u16(ske, scheme);
    dtls_put_u16(ske, sig.len);
    ske.append(sig);
    dtls_add_hs(c, tls::HS_SERVER_KEY_EXCHANGE, ske, 0);
    // CertificateRequest: ECDSA and RSA certificates, the schemes, no CAs.
    if c.cfg.client_auth != DTLS_NO_CLIENT_CERT {
        var cr: u8[>..] = [];
        cr.push(2);
        cr.push(64);                                    // ecdsa_sign
        cr.push(1);                                     // rsa_sign
        dtls_put_u16(cr, 2 * DTLS_SCHEMES.len);
        for x in DTLS_SCHEMES { dtls_put_u16(cr, x); }
        dtls_put_u16(cr, 0);
        dtls_add_hs(c, tls::HS_CERTIFICATE_REQUEST, cr, 0);
        c.cert_requested = true;
    }
    let none: u8[0] = [];
    dtls_add_hs(c, tls::HS_SERVER_HELLO_DONE, none, 0);
    dtls_start_flight(c, true);
    c.hs = if c.cert_requested { DTLS_SV_WAIT_CERT } else { DTLS_SV_WAIT_CKE };
    return 0;
}

// The client's Certificate: one, unless none is required.
fn dtls_server_certificate(c: DtlsConn&, m: const u8[:]) -> i64 {
    let r = dtls_peer_certificate_in(c, m);
    if r < 0 { return r; }
    if r == 1 && c.cfg.client_auth == DTLS_REQUIRE_ANY_CLIENT_CERT { return dtls_fail(c, tls::ALERT_HANDSHAKE_FAILURE); }
    if r == 0 {
        let cert, e = x509::parse(c.peer_cert);
        let k = cert.key_type;
        if k != x509::KEY_EC_P256 && k != x509::KEY_EC_P384 && k != x509::KEY_EC_P521 && k != x509::KEY_RSA {
            return dtls_fail(c, 43);                    // unsupported_certificate
        }
    }
    dtls_log_add(c.log, m);
    c.hs = DTLS_SV_WAIT_CKE;
    return 0;
}

// ClientKeyExchange: the client's share, the premaster secret, the keys.
fn dtls_server_key_exchange(c: DtlsConn&, m: const u8[:]) -> i64 {
    var r = DtlsRd { pos: DTLS_HS_HEADER_LEN, end: m.len, bad: false };
    let p = dtls_get_vec(r, m, 1);
    if !dtls_done(r) || p.end == p.pos { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    let pms, ok = dtls_ecdh_secret(c, m[p.pos..p.end]);
    if !ok { return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER); }
    dtls_log_add(c.log, m);
    dtls_derive_keys(c, pms);
    c.hs = if c.peer_cert.len > 0 { DTLS_SV_WAIT_CV } else { DTLS_SV_WAIT_FINISHED };
    return 0;
}

// The client's CertificateVerify, over the handshake messages before it.
fn dtls_server_certificate_verify(c: DtlsConn&, m: const u8[:]) -> i64 {
    var r = DtlsRd { pos: DTLS_HS_HEADER_LEN, end: m.len, bad: false };
    let scheme = dtls_get_u16(r, m);
    let sig = dtls_get_vec(r, m, 2);
    if !dtls_done(r) { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    let alg, h, salt, oka = dtls_scheme_alg(scheme);
    if !oka { return dtls_fail(c, tls::ALERT_ILLEGAL_PARAMETER); }
    if !dtls_verify(c, scheme, dtls_log_digest(c.log, h), m[sig.pos..sig.end]) { return dtls_fail(c, tls::ALERT_DECRYPT_ERROR); }
    dtls_log_add(c.log, m);
    c.hs = DTLS_SV_WAIT_FINISHED;
    return 0;
}

// The client's Finished, and the server's last flight: change_cipher_spec,
// Finished. It has no timer: it goes again when the client's flight does.
fn dtls_server_finished(c: DtlsConn&, m: const u8[:]) -> i64 {
    if m.len - DTLS_HS_HEADER_LEN != 12 { return dtls_fail(c, tls::ALERT_DECODE_ERROR); }
    if !dtls_finished_ok(c.suite.hash, c.master, true, dtls_log_digest(c.log, c.suite.hash), m[DTLS_HS_HEADER_LEN..]) {
        return dtls_fail(c, tls::ALERT_DECRYPT_ERROR);
    }
    dtls_log_add(c.log, m);
    c.flight.clear();
    dtls_add_ccs(c);
    let fin = tls::finished12(c.suite.hash, c.master, false, dtls_log_digest(c.log, c.suite.hash));
    dtls_add_hs(c, tls::HS_FINISHED, fin, 1);
    dtls_start_flight(c, false);
    c.hs = DTLS_HS_DONE;
    c.state = DTLS_CONNECTED;
    return 0;
}
