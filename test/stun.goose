// STUN: RFC 5769's test vectors read and checked (integrity, fingerprint,
// the IPv4 and IPv6 XOR-MAPPED-ADDRESS, long-term credentials) and written
// again byte for byte; message types; MESSAGE-INTEGRITY-SHA256; ERROR-CODE
// and UNKNOWN-ATTRIBUTES; what stun_decode refuses; the client
// transaction's RFC 8489 schedule.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v0.9.8";
import net from "SorinS/goose-net@v0.9.8";
import webrtc.stun;

var checks = 0;

fn check(ok: bool, what: const u8[:]) {
    checks++;
    if !ok {
        print("FAIL ", what);
        exit(1);
    }
}

fn hexval(c: u8) -> u8 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    return c - 'A' + 10;
}

fn tohex(b: const u8[:]) -> u8[>..] {
    let digits = "0123456789abcdef";
    var out: u8[>..] = [];
    for x in b { out.push(digits[x >> 4]); out.push(digits[x & 15]); }
    return out;
}

// Hex, spaces and newlines skipped.
fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var hi: i64 = -1;
    for c in s {
        if c == ' ' || c == '\n' { continue; }
        if hi < 0 { hi = hexval(c); } else { out.push((hi << 4 | hexval(c)) as! u8); hi = -1; }
    }
    return out;
}

let PASSWORD = "VOkJxbRl1RmTxUk/WvJxBt";

let REQUEST = """
    00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
    80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
    00 24 00 04 6e 00 01 ff
    80 29 00 08 93 2f f9 b1 51 26 3b 36
    00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20
    00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
    80 28 00 04 e5 7a 3b cf
    """;

let RESPONSE4 = """
    01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
    80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
    00 20 00 08 00 01 a1 47 e1 12 a6 43
    00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7
    80 28 00 04 c0 7d 4c 96
    """;

let RESPONSE6 = """
    01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
    80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
    00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9
    00 08 00 14 a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75 bf e3 ed 41
    80 28 00 04 c8 fb 0b 4c
    """;

let LONG_TERM = """
    00 01 00 60 21 12 a4 42 78 ad 34 33 c6 ad 72 c0 29 da 41 2e
    00 06 00 12 e3 83 9e e3 83 88 e3 83 aa e3 83 83 e3 82 af e3 82 b9 00 00
    00 15 00 1c 66 2f 2f 34 39 39 6b 39 35 34 64 36 4f 4c 33 34 6f 4c 39 46 53 54 76 79 36 34 73 41
    00 14 00 0b 65 78 61 6d 70 6c 65 2e 6f 72 67 00
    00 08 00 14 f6 70 24 65 6d d6 4a 3e 02 b8 e0 71 2e 85 c9 a2 8c a8 96 66
    """;

// §2.1: the request read, checked, and written again.
fn sample_request() {
    let d = unhex(REQUEST);
    let m, ok = stun_decode_ok(d);
    check(m.typ == webrtc::STUN_BINDING_REQUEST, "request type");
    check(webrtc::stun_class(m.typ) == webrtc::STUN_CLASS_REQUEST, "request class");
    check(webrtc::stun_method(m.typ) == webrtc::STUN_METHOD_BINDING, "request method");
    check(webrtc::stun_check_integrity(m, d, PASSWORD), "request integrity");
    check(!webrtc::stun_check_integrity(m, d, "wrong"), "request integrity, wrong key");
    check(webrtc::stun_check_fingerprint(m, d), "request fingerprint");
    let user, has_user = webrtc::stun_username(m, d);
    check(has_user && user == "evtj:h6vY", "request username");
    let sw, has_sw = webrtc::stun_software(m, d);
    check(has_sw && sw == "STUN test client", "request software");
    let prio, has_prio = webrtc::stun_priority(m, d);
    check(has_prio && prio == 0x6e0001ff, "request priority");
    let tb, has_tb = webrtc::stun_get_u64(m, d, webrtc::STUN_ATTR_ICE_CONTROLLED);
    check(has_tb && tb == 0x932ff9b151263b36, "request tie-breaker");
    print("request: ", user, " priority ", prio, " tie-breaker ", tb);

    var out: u8[>..] = [];
    webrtc::stun_begin(out, webrtc::STUN_BINDING_REQUEST, m.tid);
    webrtc::stun_add(out, webrtc::STUN_ATTR_SOFTWARE, "STUN test client");
    webrtc::stun_add_u32(out, webrtc::STUN_ATTR_PRIORITY, 0x6e0001ff);
    webrtc::stun_add_u64(out, webrtc::STUN_ATTR_ICE_CONTROLLED, 0x932ff9b151263b36);
    webrtc::stun_add(out, webrtc::STUN_ATTR_USERNAME, "evtj:h6vY", ' ');
    webrtc::stun_add_integrity(out, PASSWORD);
    webrtc::stun_add_fingerprint(out);
    check(out[..] == d[..], "request written again");
}

fn stun_decode_ok(d: const u8[:]) -> webrtc::StunMsg, bool {
    let m, ok = webrtc::stun_decode(d);
    check(ok, "decodes");
    return m, ok;
}

// §2.2 and §2.3: the responses, IPv4 and IPv6.
fn sample_response(hex: const u8[:], want: const u8[:]) {
    let d = unhex(hex);
    let m, ok = stun_decode_ok(d);
    check(m.typ == webrtc::STUN_BINDING_SUCCESS, "response type");
    check(webrtc::stun_class(m.typ) == webrtc::STUN_CLASS_SUCCESS, "response class");
    check(webrtc::stun_check_integrity(m, d, PASSWORD), "response integrity");
    check(webrtc::stun_check_fingerprint(m, d), "response fingerprint");
    let ap, has = webrtc::stun_xor_mapped_address(m, d);
    check(has, "response address");
    let s = net::addr_port_string(ap);
    check(s == want, "response address value");
    print("response: ", s);

    var out: u8[>..] = [];
    webrtc::stun_begin(out, webrtc::STUN_BINDING_SUCCESS, m.tid);
    webrtc::stun_add(out, webrtc::STUN_ATTR_SOFTWARE, "test vector", ' ');
    webrtc::stun_add_xor_mapped_address(out, ap);
    webrtc::stun_add_integrity(out, PASSWORD);
    webrtc::stun_add_fingerprint(out);
    check(out[..] == d[..], "response written again");
}

// §2.4: long-term credentials; the password after SASLprep.
fn sample_long_term() {
    let d = unhex(LONG_TERM);
    let m, ok = stun_decode_ok(d);
    let user, hu = webrtc::stun_username(m, d);
    let realm, hr = webrtc::stun_realm(m, d);
    let nonce, hn = webrtc::stun_nonce(m, d);
    check(hu && hr && hn && realm == "example.org" && nonce == "f//499k954d6OL34oL9FSTvy64sA", "long-term attributes");
    let key = webrtc::stun_long_term_key(user, realm, "TheMatrIX");
    check(webrtc::stun_check_integrity(m, d, key), "long-term integrity");
    check(!webrtc::stun_check_integrity(m, d, "TheMatrIX"), "long-term integrity needs the key");
    check(m.fingerprint_at < 0 && !webrtc::stun_check_fingerprint(m, d), "no fingerprint");
    print("long-term: realm ", realm, " key ", tohex(key));
}

fn types() {
    check(webrtc::stun_type(webrtc::STUN_METHOD_BINDING, webrtc::STUN_CLASS_REQUEST) == 0x0001, "binding request type");
    check(webrtc::stun_type(webrtc::STUN_METHOD_BINDING, webrtc::STUN_CLASS_INDICATION) == 0x0011, "binding indication type");
    check(webrtc::stun_type(webrtc::STUN_METHOD_BINDING, webrtc::STUN_CLASS_SUCCESS) == 0x0101, "binding success type");
    check(webrtc::stun_type(webrtc::STUN_METHOD_BINDING, webrtc::STUN_CLASS_ERROR) == 0x0111, "binding error type");
    // Every method and class through and back.
    for meth: u16 in 0..0x1000 {
        for cl: u16 in 0..4 {
            let t = webrtc::stun_type(meth, cl);
            check(t & 0xc000 == 0 && webrtc::stun_method(t) == meth && webrtc::stun_class(t) == cl, "type round trip");
        }
    }
    // TURN's Allocate (0x003) error response, as RFC 5766 numbers it.
    check(webrtc::stun_type(0x003, webrtc::STUN_CLASS_ERROR) == 0x0113, "allocate error type");
}

// A response with MESSAGE-INTEGRITY, -SHA256 and FINGERPRINT; an error
// response; a request with an attribute nobody knows.
fn round_trips() {
    let tid: u8[12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    var out: u8[>..] = [];
    webrtc::stun_begin(out, webrtc::STUN_BINDING_SUCCESS, tid);
    let a, aok = net::parse_addr_port("[2001:db8::7]:5000");
    webrtc::stun_add_xor_mapped_address(out, a);
    let b, bok = net::parse_addr_port("10.0.0.9:7");
    webrtc::stun_add_address(out, webrtc::STUN_ATTR_MAPPED_ADDRESS, b, false);
    webrtc::stun_add_integrity(out, "key");
    webrtc::stun_add_integrity_sha256(out, "key");
    webrtc::stun_add_fingerprint(out);
    let m, ok = stun_decode_ok(out);
    check(webrtc::stun_check_integrity(m, out, "key"), "integrity before sha256");
    check(webrtc::stun_check_integrity_sha256(m, out, "key"), "sha256 integrity");
    check(!webrtc::stun_check_integrity_sha256(m, out, "kez"), "sha256 integrity, wrong key");
    check(webrtc::stun_check_fingerprint(m, out), "fingerprint after both");
    let x, hx = webrtc::stun_xor_mapped_address(m, out);
    let y, hy = webrtc::stun_mapped_address(m, out);
    check(hx && hy && net::addr_port_string(x) == "[2001:db8::7]:5000" && net::addr_port_string(y) == "10.0.0.9:7", "addresses");
    // A bit flipped anywhere before FINGERPRINT breaks it, and the integrity.
    for i in out.len - 8 {
        var bad = copy(out);
        bad[i] = bad[i] ^ 0x10;
        let bm, bok2 = webrtc::stun_decode(bad);
        if !bok2 { continue; }
        check(!webrtc::stun_check_fingerprint(bm, bad), "a flipped bit breaks the fingerprint");
    }

    var e: u8[>..] = [];
    webrtc::stun_begin(e, webrtc::STUN_BINDING_ERROR, tid);
    webrtc::stun_add_error_code(e, webrtc::STUN_ERR_ROLE_CONFLICT, webrtc::stun_reason(webrtc::STUN_ERR_ROLE_CONFLICT));
    let unknown: u16[2] = [0x7777, 0x0042];
    webrtc::stun_add_unknown_attributes(e, unknown);
    webrtc::stun_add_fingerprint(e);
    let em, eok = stun_decode_ok(e);
    let code, reason, hc = webrtc::stun_error_code(em, e);
    check(hc && code == 487 && reason == "Role Conflict", "error code");
    let ua = webrtc::stun_unknown_attributes(em, e);
    check(ua.len == 2 && ua[0] == 0x7777 && ua[1] == 0x0042, "unknown attributes");
    print("error: ", code, " ", reason, " unknown ", ua);

    var r: u8[>..] = [];
    webrtc::stun_begin(r, webrtc::STUN_BINDING_REQUEST, tid);
    webrtc::stun_add(r, 0x7777, "?");
    webrtc::stun_add(r, 0xc001, "skip me");
    webrtc::stun_add_flag(r, webrtc::STUN_ATTR_USE_CANDIDATE);
    let rm, rok = stun_decode_ok(r);
    let req = webrtc::stun_unknown_required(rm);
    check(req.len == 1 && req[0] == 0x7777, "comprehension-required unknown");
    check(webrtc::stun_has(rm, webrtc::STUN_ATTR_USE_CANDIDATE), "use-candidate flag");
}

fn refusals() {
    let d = unhex(REQUEST);
    check(webrtc::stun_is_message(d), "the request is STUN");
    var bad = copy(d);
    bad[4] = 0;
    check(!webrtc::stun_is_message(bad), "a wrong cookie");
    var bad2 = copy(d);
    bad2[0] = 0x40;
    check(!webrtc::stun_is_message(bad2), "the top bits set");
    let short = d[..d.len - 4];
    let m1, ok1 = webrtc::stun_decode(short);
    check(!ok1, "a message shorter than its length");
    // An attribute running past the end.
    var over = copy(d);
    over[22] = 0x00; over[23] = 0xff;
    let m2, ok2 = webrtc::stun_decode(over);
    check(!ok2, "an attribute past the end");
    // Something after FINGERPRINT.
    var after = copy(d);
    after.append(unhex("80 22 00 00"));
    webrtc::stun_fix_length(after);
    let m3, ok3 = webrtc::stun_decode(after);
    check(!ok3, "an attribute after the fingerprint");
    // An attribute after MESSAGE-INTEGRITY is not kept.
    let tid: u8[12] = [0; 12];
    var mi: u8[>..] = [];
    webrtc::stun_begin(mi, webrtc::STUN_BINDING_REQUEST, tid);
    webrtc::stun_add_integrity(mi, "k");
    webrtc::stun_add(mi, webrtc::STUN_ATTR_USERNAME, "late");
    let m4, ok4 = stun_decode_ok(mi);
    check(!webrtc::stun_has(m4, webrtc::STUN_ATTR_USERNAME) && webrtc::stun_check_integrity(m4, mi, "k"), "after integrity, ignored");
    // A DTLS record and an RTP packet are not STUN.
    let dtls = unhex("16 fe fd 00 00 00 00 00 00 00 00 00 10 01 00 00 04 00 00 00 00");
    check(!webrtc::stun_is_message(dtls), "DTLS is not STUN");
}

// RFC 8489's schedule: sends at 0, 0.5, 1.5, 3.5, 7.5, 15.5, 31.5 s;
// failed at 39.5 s.
fn transaction() {
    var req: u8[>..] = [];
    webrtc::stun_begin(req, webrtc::STUN_BINDING_REQUEST, webrtc::stun_new_tid());
    webrtc::stun_add_fingerprint(req);
    let t0: i64 = 1000000000;
    var t = webrtc::stun_transaction(req, t0);
    var sends: i64[>..] = [];
    var now = t0;
    while t.state == webrtc::STUN_TX_PENDING {
        if webrtc::stun_tx_due(t, now) { sends.push((now - t0) / 1000); }
        let nx = webrtc::stun_tx_next(t);
        if nx == 0 { break; }
        now = nx;
    }
    check(t.state == webrtc::STUN_TX_TIMEOUT && now - t0 == 39500000, "fails at 39.5 s");
    let want: i64[7] = [0, 500, 1500, 3500, 7500, 15500, 31500];
    check(sends[..] == want[..], "the send times");
    print("transaction: sends at ", sends, " ms, failed at ", (now - t0) / 1000, " ms");

    // A response ends it; a response to another transaction does not.
    var t2 = webrtc::stun_transaction(req, t0);
    check(webrtc::stun_tx_due(t2, t0), "first send");
    var other: u8[>..] = [];
    webrtc::stun_begin(other, webrtc::STUN_BINDING_SUCCESS, webrtc::stun_new_tid());
    let om, ook = stun_decode_ok(other);
    check(!webrtc::stun_tx_answer(t2, om), "another transaction's response");
    var resp: u8[>..] = [];
    webrtc::stun_begin(resp, webrtc::STUN_BINDING_SUCCESS, t2.tid);
    let rm, rok = stun_decode_ok(resp);
    check(webrtc::stun_tx_answer(t2, rm) && t2.state == webrtc::STUN_TX_DONE, "its response");
    check(!webrtc::stun_tx_due(t2, t0 + 600000) && webrtc::stun_tx_next(t2) == 0, "done: nothing more");
}

fn main() {
    sample_request();
    sample_response(RESPONSE4, "192.0.2.1:32853");
    sample_response(RESPONSE6, "[2001:db8:1234:5678:11:2233:4455:6677]:32853");
    sample_long_term();
    types();
    round_trips();
    refusals();
    transaction();
    print("stun: ", checks, " checks passed");
}
