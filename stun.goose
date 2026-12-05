// webrtc.stun: STUN (RFC 8489) as ICE uses it, after Go's pion/stun:
// messages read and written, the attributes RFC 8489 and RFC 8445 define,
// MESSAGE-INTEGRITY (HMAC-SHA1) and MESSAGE-INTEGRITY-SHA256 with short-
// and long-term credentials, FINGERPRINT; a client transaction with RFC
// 8489's retransmissions, sans-IO; and a Binding request over UDP for the
// address a STUN server sees (server-reflexive discovery).
//
// A message is read into a StunMsg, which keeps where each attribute is in
// the caller's bytes and copies nothing; the getters take both. A message
// is written into an empty u8[>..]: stun_begin, then the attributes, then
// MESSAGE-INTEGRITY and FINGERPRINT last; the header's length is kept
// right after each.
//
//   var out: u8[>..] = [];
//   stun_begin(out, STUN_BINDING_REQUEST, stun_new_tid());
//   stun_add(out, STUN_ATTR_USERNAME, "evtj:h6vY");
//   stun_add_integrity(out, password);
//   stun_add_fingerprint(out);
//
//   let m, ok = stun_decode(d);
//   if ok && stun_check_integrity(m, d, password) && stun_check_fingerprint(m, d) { ... }
//   let mapped, has = stun_xor_mapped_address(m, d);
//
// What it leaves out: TURN's attributes and methods, the long-term
// mechanism's server side (nonces and realms are read and written, not
// managed), PASSWORD-ALGORITHMS and USERHASH negotiation, SASLprep (ICE's
// credentials are ASCII; a long-term password is taken as prepared).
//
// Every name here starts with stun_ or STUN_: the namespace is shared with
// the other layers.
//
// Times are microseconds.

namespace webrtc;

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import net from "SorinS/goose-net@v0.9.8";
import crypto.bignum.hmac;
import net.ip;

let STUN_HEADER: i64 = 20;
let STUN_MAGIC: u32 = 0x2112a442;
let STUN_FINGERPRINT_XOR: u32 = 0x5354554e;
let STUN_MAX_ATTRS: i64 = 32;

// Classes (§5): the two bits spread through the type.
let STUN_CLASS_REQUEST: u16 = 0;
let STUN_CLASS_INDICATION: u16 = 1;
let STUN_CLASS_SUCCESS: u16 = 2;
let STUN_CLASS_ERROR: u16 = 3;

let STUN_METHOD_BINDING: u16 = 0x001;

let STUN_BINDING_REQUEST: u16 = 0x0001;
let STUN_BINDING_INDICATION: u16 = 0x0011;
let STUN_BINDING_SUCCESS: u16 = 0x0101;
let STUN_BINDING_ERROR: u16 = 0x0111;

// Attributes: below 0x8000 a receiver must understand them
// (comprehension-required), at and above it may skip them.
let STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
let STUN_ATTR_USERNAME: u16 = 0x0006;
let STUN_ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
let STUN_ATTR_ERROR_CODE: u16 = 0x0009;
let STUN_ATTR_UNKNOWN_ATTRIBUTES: u16 = 0x000a;
let STUN_ATTR_REALM: u16 = 0x0014;
let STUN_ATTR_NONCE: u16 = 0x0015;
let STUN_ATTR_MESSAGE_INTEGRITY_SHA256: u16 = 0x001c;
let STUN_ATTR_PASSWORD_ALGORITHM: u16 = 0x001d;
let STUN_ATTR_USERHASH: u16 = 0x001e;
let STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
let STUN_ATTR_PRIORITY: u16 = 0x0024;              // RFC 8445
let STUN_ATTR_USE_CANDIDATE: u16 = 0x0025;         // RFC 8445
let STUN_ATTR_PASSWORD_ALGORITHMS: u16 = 0x8002;
let STUN_ATTR_ALTERNATE_DOMAIN: u16 = 0x8003;
let STUN_ATTR_SOFTWARE: u16 = 0x8022;
let STUN_ATTR_ALTERNATE_SERVER: u16 = 0x8023;
let STUN_ATTR_FINGERPRINT: u16 = 0x8028;
let STUN_ATTR_ICE_CONTROLLED: u16 = 0x8029;        // RFC 8445
let STUN_ATTR_ICE_CONTROLLING: u16 = 0x802a;       // RFC 8445

// ERROR-CODE values (§14.8, RFC 8445 §7.3.1.1).
let STUN_ERR_TRY_ALTERNATE: i64 = 300;
let STUN_ERR_BAD_REQUEST: i64 = 400;
let STUN_ERR_UNAUTHORIZED: i64 = 401;
let STUN_ERR_UNKNOWN_ATTRIBUTE: i64 = 420;
let STUN_ERR_STALE_NONCE: i64 = 438;
let STUN_ERR_ROLE_CONFLICT: i64 = 487;
let STUN_ERR_SERVER_ERROR: i64 = 500;

// --- Bytes ----------------------------------------------------------------------

fn stun_be16(b: const u8[:], at: i64) -> u16 { (b[at] as u16) << 8 | b[at + 1] }

fn stun_be32(b: const u8[:], at: i64) -> u32 {
    (b[at] as u32) << 24 | (b[at + 1] as u32) << 16 | (b[at + 2] as u32) << 8 | b[at + 3]
}

fn stun_put16(out: u8[>..]&, v: u16) {
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}

fn stun_put32(out: u8[>..]&, v: u32) {
    out.push((v >> 24) as! u8);
    out.push((v >> 16) as! u8);
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}

fn stun_set16(b: u8[:], at: i64, v: u16) {
    b[at] = (v >> 8) as! u8;
    b[at + 1] = v as! u8;
}

// CRC-32 (ISO-HDLC, as zlib's), for FINGERPRINT.
fn stun_crc_table() -> u32[256] {
    var t: u32[256] = [0; 256];
    for n in 256 {
        var c = n as! u32;
        for k in 8 { c = if c & 1 == 1 { 0xedb88320 ^ (c >> 1) } else { c >> 1 }; }
        t[n] = c;
    }
    return t;
}

let STUN_CRC: u32[256] = stun_crc_table();

fn stun_crc32(b: const u8[:]) -> u32 {
    var c: u32 = 0xffffffff;
    for x in b { c = STUN_CRC[(c ^ x) & 0xff] ^ (c >> 8); }
    return c ^ 0xffffffff;
}

// Equal, in a time that does not depend on where they differ.
fn stun_same_ct(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var d: u8 = 0;
    for i in a.len { d = d | (a[i] ^ b[i]); }
    return d == 0;
}

// --- Types ----------------------------------------------------------------------

// A message type from a method and a class (§5): M0-M3, C0, M4-M6, C1, M7-M11.
fn stun_type(method: u16, class: u16) -> u16 {
    (method & 0x000f) | (method & 0x0070) << 1 | (method & 0x0f80) << 2 | (class & 1) << 4 | (class & 2) << 7
}

fn stun_method(t: u16) -> u16 { (t & 0x000f) | (t & 0x00e0) >> 1 | (t & 0x3e00) >> 2 }
fn stun_class(t: u16) -> u16 { (t >> 4) & 1 | (t >> 7) & 2 }

// A fresh transaction ID: 96 random bits.
fn stun_new_tid() -> u8[12] {
    var t: u8[12] = [0; 12];
    let ok = ::random_bytes(t);
    assert(ok);
    return t;
}

// --- Reading --------------------------------------------------------------------

// An attribute: its type, and its value at b[at..at + len].
struct StunAttr { typ: u16, at: i64, len: i64 }

// A message read from bytes: its type, transaction ID and attributes, and
// where the integrity and fingerprint attributes start (-1: absent).
// Attributes after MESSAGE-INTEGRITY other than MESSAGE-INTEGRITY-SHA256
// and FINGERPRINT are not kept (§14.5); nothing may follow FINGERPRINT.
struct StunMsg {
    typ: u16,
    tid: u8[12],
    attrs: StunAttr[..32],
    integrity_at: i64,
    integrity256_at: i64,
    fingerprint_at: i64,
}

// Whether b looks like a STUN message (§6): the first two bits zero, the
// magic cookie, a length that is the rest of b and a multiple of 4.
fn stun_is_message(b: const u8[:]) -> bool {
    if b.len < STUN_HEADER || b[0] & 0xc0 != 0 { return false; }
    if stun_be32(b, 4) != STUN_MAGIC { return false; }
    let n = stun_be16(b, 2) as i64;
    return n % 4 == 0 && n + STUN_HEADER == b.len;
}

// A message, and whether b is one: the header right, every attribute
// inside it, FINGERPRINT (if any) last. At most 32 attributes are kept.
fn stun_decode(b: const u8[:]) -> StunMsg, bool {
    var m = StunMsg { typ: 0, tid: [0; 12], attrs: [], integrity_at: -1, integrity256_at: -1, fingerprint_at: -1 };
    if !stun_is_message(b) { return m, false; }
    m.typ = stun_be16(b, 0);
    for i in 12 { m.tid[i] = b[8 + i]; }
    var at = STUN_HEADER;
    while at < b.len {
        if at + 4 > b.len { return m, false; }
        let typ = stun_be16(b, at);
        let n = stun_be16(b, at + 2) as i64;
        let padded = (n + 3) / 4 * 4;
        if at + 4 + padded > b.len { return m, false; }
        if m.fingerprint_at >= 0 { return m, false; }
        let after_integrity = m.integrity_at >= 0 || m.integrity256_at >= 0;
        if typ == STUN_ATTR_FINGERPRINT {
            if n != 4 { return m, false; }
            m.fingerprint_at = at;
        } else if typ == STUN_ATTR_MESSAGE_INTEGRITY {
            if n != 20 { return m, false; }
            if !after_integrity { m.integrity_at = at; }
        } else if typ == STUN_ATTR_MESSAGE_INTEGRITY_SHA256 {
            if n < 16 || n > 32 || n % 4 != 0 { return m, false; }
            if m.integrity256_at < 0 { m.integrity256_at = at; }
        }
        let keep = !after_integrity || typ == STUN_ATTR_FINGERPRINT || typ == STUN_ATTR_MESSAGE_INTEGRITY_SHA256;
        if keep && m.attrs.len < STUN_MAX_ATTRS { m.attrs.push(StunAttr { typ: typ, at: at + 4, len: n }); }
        at += 4 + padded;
    }
    return m, true;
}

// The first attribute of a type: its index in m.attrs, or -1.
fn stun_find(m: const StunMsg&, typ: u16) -> i64 {
    for k in m.attrs.len { if m.attrs[k].typ == typ { return k; } }
    return -1;
}

fn stun_has(m: const StunMsg&, typ: u16) -> bool { stun_find(m, typ) >= 0 }

// An attribute's value, and whether there is one.
fn stun_get(m: const StunMsg&, b: const u8[:], typ: u16) -> const u8[:], bool {
    let k = stun_find(m, typ);
    if k < 0 { return b[0..0], false; }
    return b[m.attrs[k].at..m.attrs[k].at + m.attrs[k].len], true;
}

fn stun_username(m: const StunMsg&, b: const u8[:]) -> const u8[:], bool { return stun_get(m, b, STUN_ATTR_USERNAME); }
fn stun_software(m: const StunMsg&, b: const u8[:]) -> const u8[:], bool { return stun_get(m, b, STUN_ATTR_SOFTWARE); }
fn stun_realm(m: const StunMsg&, b: const u8[:]) -> const u8[:], bool { return stun_get(m, b, STUN_ATTR_REALM); }
fn stun_nonce(m: const StunMsg&, b: const u8[:]) -> const u8[:], bool { return stun_get(m, b, STUN_ATTR_NONCE); }

// A 32-bit attribute (PRIORITY).
fn stun_get_u32(m: const StunMsg&, b: const u8[:], typ: u16) -> u32, bool {
    let v, ok = stun_get(m, b, typ);
    if !ok || v.len != 4 { return 0, false; }
    return stun_be32(v, 0), true;
}

// A 64-bit attribute (ICE-CONTROLLED, ICE-CONTROLLING).
fn stun_get_u64(m: const StunMsg&, b: const u8[:], typ: u16) -> u64, bool {
    let v, ok = stun_get(m, b, typ);
    if !ok || v.len != 8 { return 0, false; }
    return (stun_be32(v, 0) as u64) << 32 | stun_be32(v, 4), true;
}

fn stun_priority(m: const StunMsg&, b: const u8[:]) -> u32, bool { return stun_get_u32(m, b, STUN_ATTR_PRIORITY); }

fn stun_no_addr_port() -> net::AddrPort { net::AddrPort { addr: net::no_addr(), port: 0 } }

// The same address and port, an IPv4-mapped address the same as the IPv4 one.
fn stun_same_addr_port(a: const net::AddrPort&, b: const net::AddrPort&) -> bool {
    let x = net::unmap(a.addr);
    let y = net::unmap(b.addr);
    return a.port == b.port && net::addr_equal(x, y);
}

// An address attribute's value (§14.1, §14.2): family, port, address; the
// XOR form taken apart with the magic cookie and the transaction ID.
fn stun_read_address(v: const u8[:], tid: const u8[:], xor: bool) -> net::AddrPort, bool {
    var ap = stun_no_addr_port();
    if v.len < 4 { return ap, false; }
    var port = stun_be16(v, 2);
    if xor { port = port ^ (STUN_MAGIC >> 16) as! u16; }
    var n = 0;
    if v[1] == 1 && v.len == 8 { n = 4; }
    else if v[1] == 2 && v.len == 20 { n = 16; }
    else { return ap, false; }
    var mask: u8[16] = [0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for i in 12 { mask[4 + i] = tid[i]; }
    var raw: u8[16] = [0; 16];
    for i in n { raw[i] = if xor { v[4 + i] ^ mask[i] } else { v[4 + i] }; }
    let a, ok = net::addr_from_bytes(raw[..n]);
    if !ok { return ap, false; }
    ap.addr = a;
    ap.port = port;
    return ap, true;
}

fn stun_xor_mapped_address(m: const StunMsg&, b: const u8[:]) -> net::AddrPort, bool {
    let v, ok = stun_get(m, b, STUN_ATTR_XOR_MAPPED_ADDRESS);
    if !ok { return stun_no_addr_port(), false; }
    return stun_read_address(v, m.tid, true);
}

fn stun_mapped_address(m: const StunMsg&, b: const u8[:]) -> net::AddrPort, bool {
    let v, ok = stun_get(m, b, STUN_ATTR_MAPPED_ADDRESS);
    if !ok { return stun_no_addr_port(), false; }
    return stun_read_address(v, m.tid, false);
}

// ERROR-CODE (§14.8): the code (300-699) and the reason phrase.
fn stun_error_code(m: const StunMsg&, b: const u8[:]) -> i64, const u8[:], bool {
    let v, ok = stun_get(m, b, STUN_ATTR_ERROR_CODE);
    if !ok || v.len < 4 { return 0, b[0..0], false; }
    let code = (v[2] & 7) as i64 * 100 + v[3];
    if code < 300 || code > 699 { return 0, b[0..0], false; }
    return code, v[4..], true;
}

// UNKNOWN-ATTRIBUTES (§14.9): the types listed.
fn stun_unknown_attributes(m: const StunMsg&, b: const u8[:]) -> u16[..16] {
    var out: u16[..16] = [];
    let v, ok = stun_get(m, b, STUN_ATTR_UNKNOWN_ATTRIBUTES);
    if !ok { return out; }
    var at = 0;
    while at + 2 <= v.len && out.len < out.cap { out.push(stun_be16(v, at)); at += 2; }
    return out;
}

// Whether this package understands an attribute.
fn stun_known_attr(typ: u16) -> bool {
    return typ == STUN_ATTR_MAPPED_ADDRESS || typ == STUN_ATTR_USERNAME || typ == STUN_ATTR_MESSAGE_INTEGRITY
        || typ == STUN_ATTR_ERROR_CODE || typ == STUN_ATTR_UNKNOWN_ATTRIBUTES || typ == STUN_ATTR_REALM
        || typ == STUN_ATTR_NONCE || typ == STUN_ATTR_MESSAGE_INTEGRITY_SHA256 || typ == STUN_ATTR_PASSWORD_ALGORITHM
        || typ == STUN_ATTR_USERHASH || typ == STUN_ATTR_XOR_MAPPED_ADDRESS || typ == STUN_ATTR_PRIORITY
        || typ == STUN_ATTR_USE_CANDIDATE || typ >= 0x8000;
}

// The comprehension-required attributes of m this package does not
// understand: a request with any gets a 420 naming them (§6.3.1).
fn stun_unknown_required(m: const StunMsg&) -> u16[..16] {
    var out: u16[..16] = [];
    for a in m.attrs { if !stun_known_attr(a.typ) && out.len < out.cap { out.push(a.typ); } }
    return out;
}

// --- Writing --------------------------------------------------------------------

// A header into out, which must be empty: the type, length 0, the cookie,
// the transaction ID.
fn stun_begin(out: u8[>..]&, typ: u16, tid: const u8[:]) {
    assert(out.len == 0 && tid.len == 12);
    stun_put16(out, typ);
    stun_put16(out, 0);
    stun_put32(out, STUN_MAGIC);
    out.append(tid);
}

fn stun_fix_length(out: u8[>..]&) { stun_set16(out, 2, (out.len - STUN_HEADER) as! u16); }

// An attribute: its header, its value, padding to 4 bytes (zeros, or fill:
// RFC 5769's vectors pad with spaces).
fn stun_add(out: u8[>..]&, typ: u16, v: const u8[:], fill: u8 = 0) {
    assert(v.len <= 0xffff);
    stun_put16(out, typ);
    stun_put16(out, v.len as! u16);
    out.append(v);
    while out.len % 4 != 0 { out.push(fill); }
    stun_fix_length(out);
}

fn stun_add_u32(out: u8[>..]&, typ: u16, v: u32) {
    var b: u8[>..] = [];
    stun_put32(b, v);
    stun_add(out, typ, b);
}

fn stun_add_u64(out: u8[>..]&, typ: u16, v: u64) {
    var b: u8[>..] = [];
    stun_put32(b, (v >> 32) as! u32);
    stun_put32(b, v as! u32);
    stun_add(out, typ, b);
}

// An attribute with no value (USE-CANDIDATE).
fn stun_add_flag(out: u8[>..]&, typ: u16) { stun_add(out, typ, ""); }

// MAPPED-ADDRESS or XOR-MAPPED-ADDRESS (and the like) for ap; the XOR
// form with this message's transaction ID, so after stun_begin.
fn stun_add_address(out: u8[>..]&, typ: u16, ap: const net::AddrPort&, xor: bool) {
    let a = net::unmap(ap.addr);
    let raw = net::addr_bytes(a);
    assert(raw.len == 4 || raw.len == 16);
    var mask: u8[16] = [0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for i in 12 { mask[4 + i] = out[8 + i]; }
    var v: u8[>..] = [];
    v.push(0);
    v.push(if raw.len == 4 { 1 } else { 2 });
    var port = ap.port as! u16;
    if xor { port = port ^ (STUN_MAGIC >> 16) as! u16; }
    stun_put16(v, port);
    for i in raw.len { v.push(if xor { raw[i] ^ mask[i] } else { raw[i] }); }
    stun_add(out, typ, v);
}

fn stun_add_xor_mapped_address(out: u8[>..]&, ap: const net::AddrPort&) {
    stun_add_address(out, STUN_ATTR_XOR_MAPPED_ADDRESS, ap, true);
}

// ERROR-CODE: a code 300-699 and its reason.
fn stun_add_error_code(out: u8[>..]&, code: i64, reason: const u8[:]) {
    assert(code >= 300 && code <= 699);
    var v: u8[>..] = [0, 0, (code / 100) as! u8, (code % 100) as! u8];
    v.append(reason);
    stun_add(out, STUN_ATTR_ERROR_CODE, v);
}

fn stun_add_unknown_attributes(out: u8[>..]&, types: const u16[:]) {
    var v: u8[>..] = [];
    for t in types { stun_put16(v, t); }
    stun_add(out, STUN_ATTR_UNKNOWN_ATTRIBUTES, v);
}

// The reason phrase that goes with a code, for error responses.
fn stun_reason(code: i64) -> const u8[:] {
    if code == STUN_ERR_TRY_ALTERNATE { return "Try Alternate"; }
    if code == STUN_ERR_BAD_REQUEST { return "Bad Request"; }
    if code == STUN_ERR_UNAUTHORIZED { return "Unauthorized"; }
    if code == STUN_ERR_UNKNOWN_ATTRIBUTE { return "Unknown Attribute"; }
    if code == STUN_ERR_STALE_NONCE { return "Stale Nonce"; }
    if code == STUN_ERR_ROLE_CONFLICT { return "Role Conflict"; }
    return "Server Error";
}

// --- Integrity and fingerprint ----------------------------------------------------

// The short-term key is the password itself (§9.1.1); the long-term key
// is MD5(username ":" realm ":" password) (§9.2.2), the password already
// SASLprep'd.
fn stun_long_term_key(username: const u8[:], realm: const u8[:], password: const u8[:]) -> u8[16] {
    var s: u8[>..] = [];
    s.append(username);
    s.push(':');
    s.append(realm);
    s.push(':');
    s.append(password);
    let h = bignum::hash_bits(bignum::HASH_MD5, s);
    var k: u8[16] = [0; 16];
    for i in 16 { k[i] = h[i]; }
    return k;
}

// The bytes an integrity or fingerprint attribute at `at` covers: the
// message before it, with the header's length as though the message ended
// right after that attribute (of n value bytes).
fn stun_covered(b: const u8[:], at: i64, n: i64) -> u8[>..] {
    var c: u8[>..] = [];
    c.append(b[..at]);
    stun_set16(c, 2, (at + 4 + n - STUN_HEADER) as! u16);
    return c;
}

// MESSAGE-INTEGRITY: HMAC-SHA1 with key over the message so far (§14.5).
fn stun_add_integrity(out: u8[>..]&, key: const u8[:]) {
    let mac = bignum::hmac(bignum::HASH_SHA1, key, stun_covered(out, out.len, 20));
    stun_add(out, STUN_ATTR_MESSAGE_INTEGRITY, mac);
}

// MESSAGE-INTEGRITY-SHA256: HMAC-SHA256, all 32 bytes (§14.6).
fn stun_add_integrity_sha256(out: u8[>..]&, key: const u8[:]) {
    let mac = bignum::hmac(bignum::HASH_SHA256, key, stun_covered(out, out.len, 32));
    stun_add(out, STUN_ATTR_MESSAGE_INTEGRITY_SHA256, mac);
}

// FINGERPRINT: CRC-32 of the message so far, xor 0x5354554e (§14.7).
fn stun_add_fingerprint(out: u8[>..]&) {
    let crc = stun_crc32(stun_covered(out, out.len, 4)) ^ STUN_FINGERPRINT_XOR;
    var v: u8[>..] = [];
    stun_put32(v, crc);
    stun_add(out, STUN_ATTR_FINGERPRINT, v);
}

// Whether m carries MESSAGE-INTEGRITY and it is right for key.
fn stun_check_integrity(m: const StunMsg&, b: const u8[:], key: const u8[:]) -> bool {
    if m.integrity_at < 0 { return false; }
    let at = m.integrity_at;
    let mac = bignum::hmac(bignum::HASH_SHA1, key, stun_covered(b, at, 20));
    return stun_same_ct(mac, b[at + 4..at + 24]);
}

// Whether m carries MESSAGE-INTEGRITY-SHA256 and it is right for key (a
// value truncated to 16 bytes or more compared as far as it goes).
fn stun_check_integrity_sha256(m: const StunMsg&, b: const u8[:], key: const u8[:]) -> bool {
    if m.integrity256_at < 0 { return false; }
    let at = m.integrity256_at;
    let n = stun_be16(b, at + 2) as i64;
    let mac = bignum::hmac(bignum::HASH_SHA256, key, stun_covered(b, at, n));
    return stun_same_ct(mac[..n], b[at + 4..at + 4 + n]);
}

// Whether m carries FINGERPRINT and it is right.
fn stun_check_fingerprint(m: const StunMsg&, b: const u8[:]) -> bool {
    if m.fingerprint_at < 0 { return false; }
    let at = m.fingerprint_at;
    let crc = stun_crc32(stun_covered(b, at, 4)) ^ STUN_FINGERPRINT_XOR;
    return crc == stun_be32(b, at + 4);
}

// --- Client transactions (§6.2.1) --------------------------------------------------

// A request sent over UDP until answered: at 0, RTO, 3 RTO, 7 RTO ... (the
// interval doubling), Rc sends in all, then failed Rm RTO after the last.
// RFC 8489's defaults: RTO 500 ms, Rc 7, Rm 16, so the seventh goes at
// 31.5 s and the transaction fails at 39.5 s.
let STUN_RTO: i64 = 500000;
let STUN_RC: i64 = 7;
let STUN_RM: i64 = 16;

let STUN_TX_PENDING: i64 = 0;
let STUN_TX_DONE: i64 = 1;
let STUN_TX_TIMEOUT: i64 = 2;

struct StunTransaction {
    tid: u8[12],
    req: u8[..576],
    rto0: i64, rto: i64,          // the first RTO, and the one after the next send
    rc: i64, rm: i64,
    sent: i64,                    // sends so far
    next: i64,                    // the next send, or after the last the time it fails
    state: i64,
}

// A transaction for the request in req (its transaction ID is req's), the
// first send due at now.
fn stun_transaction(req: const u8[:], now: i64, rto: i64 = STUN_RTO, rc: i64 = STUN_RC, rm: i64 = STUN_RM) -> StunTransaction {
    var t = StunTransaction { tid: [0; 12], req: [], rto0: rto, rto: rto, rc: rc, rm: rm, sent: 0, next: now, state: STUN_TX_PENDING };
    for i in 12 { t.tid[i] = req[8 + i]; }
    t.req.append(req);
    return t;
}

// Whether the request should go out now (the caller sends t.req); a
// transaction whose last wait has passed becomes STUN_TX_TIMEOUT.
fn stun_tx_due(t: StunTransaction&, now: i64) -> bool {
    if t.state != STUN_TX_PENDING || now < t.next { return false; }
    if t.sent >= t.rc {
        t.state = STUN_TX_TIMEOUT;
        return false;
    }
    t.sent++;
    if t.sent == t.rc {
        t.next = now + t.rm * t.rto0;
    } else {
        t.next = now + t.rto;
        t.rto *= 2;
    }
    return true;
}

// When the transaction next wants stun_tx_due called (0: never).
fn stun_tx_next(t: const StunTransaction&) -> i64 { if t.state == STUN_TX_PENDING { t.next } else { 0 } }

// Whether m answers t (its transaction ID, a response class); if so t is done.
fn stun_tx_answer(t: StunTransaction&, m: const StunMsg&) -> bool {
    if t.state != STUN_TX_PENDING || m.tid[..] != t.tid[..] { return false; }
    let c = stun_class(m.typ);
    if c != STUN_CLASS_SUCCESS && c != STUN_CLASS_ERROR { return false; }
    t.state = STUN_TX_DONE;
    return true;
}

// --- Binding over UDP -----------------------------------------------------------

// A STUN server's address: host (a name or an address) and port, the
// first IPv4 address the resolver has (else the first), and whether it
// resolved.
fn stun_server_addr(host: const u8[:], port: i64) -> net::AddrPort, bool {
    var ap = stun_no_addr_port();
    let addrs, e = net::lookup_host(host);
    if e < 0 || addrs.len == 0 { return ap, false; }
    ap.addr = net::unmap(addrs[0]);
    for a in addrs { if net::unmap(a).kind == 4 { ap.addr = net::unmap(a); break; } }
    ap.port = port;
    return ap, true;
}

// A Binding request from the socket fd (a listen_udp one) to server, sent
// again as RFC 8489 has it until a response comes or timeout_ms passes:
// the address the server saw (XOR-MAPPED-ADDRESS, else MAPPED-ADDRESS)
// and 0; net::ERR_TIMEOUT; or net::ERR_IO for an error response or a
// response without an address. Datagrams from elsewhere, or not this
// transaction's, are dropped.
fn stun_binding(fd: i64, server: const net::AddrPort&, timeout_ms: i64) -> net::AddrPort, i64 {
    var req: u8[>..] = [];
    stun_begin(req, STUN_BINDING_REQUEST, stun_new_tid());
    stun_add_fingerprint(req);
    let start = time_ns() / 1000;
    let deadline = start + timeout_ms * 1000;
    var t = stun_transaction(req, start);
    var buf: u8[1500] = [0; 1500];
    loop {
        let now = time_ns() / 1000;
        if stun_tx_due(t, now) { let n = net::send_to(fd, t.req, server); }
        if t.state == STUN_TX_TIMEOUT || now >= deadline { return stun_no_addr_port(), net::ERR_TIMEOUT; }
        let wait = ::max(::min(t.next, deadline) - now, 1000);
        let n, from = net::recv_from(fd, buf, ((wait + 999) / 1000) as! i32);
        if n <= 0 { continue; }
        let d = buf[..n];
        let m, ok = stun_decode(d);
        if !ok || !stun_same_addr_port(from, server) { continue; }
        if !stun_tx_answer(t, m) { continue; }
        if stun_class(m.typ) == STUN_CLASS_ERROR { return stun_no_addr_port(), net::ERR_IO; }
        let x, has_x = stun_xor_mapped_address(m, d);
        if has_x { return x, 0; }
        let a, has_a = stun_mapped_address(m, d);
        if has_a { return a, 0; }
        return stun_no_addr_port(), net::ERR_IO;
    }
}
