// webrtc.dtls_msg: DTLS 1.2's handshake framing (RFC 6347 §4.2.2,
// §4.2.3): the 12-byte header with message_seq and the fragment's offset
// and length, fragments reassembled in any order and with overlaps; the
// ClientHello read whole, with its cookie (§4.2.1), and the stateless
// cookie itself; the extensions WebRTC uses, use_srtp's profiles (RFC
// 5764) and their key lengths.

namespace webrtc;

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import crypto.tls;
import crypto.bignum;
import crypto.bignum.hmac;
import crypto.bignum.ct;
import dtls_record;

let DTLS_HS_HEADER_LEN: i64 = 12;
let DTLS_HS_HELLO_VERIFY_REQUEST: u8 = 3;

// The largest handshake message taken (a certificate chain of a few
// RSA certificates), and how many messages ahead of the next expected
// are kept while they arrive.
let DTLS_MAX_MESSAGE: i64 = 16384;
let DTLS_SLOTS: i64 = 8;
let DTLS_MAX_RANGES: i64 = 16;

// Extensions: TLS's, and use_srtp (RFC 5764 §4.1.1).
let DTLS_EXT_SUPPORTED_GROUPS: i64 = 10;
let DTLS_EXT_EC_POINT_FORMATS: i64 = 11;
let DTLS_EXT_SIGNATURE_ALGORITHMS: i64 = 13;
let DTLS_EXT_USE_SRTP: i64 = 14;
let DTLS_EXT_EXTENDED_MASTER_SECRET: i64 = 23;
let DTLS_EXT_RENEGOTIATION_INFO: i64 = 0xff01;
let DTLS_RENEGOTIATION_SCSV: i64 = 0x00ff;

// SRTP protection profiles (RFC 5764 §4.1.2, RFC 7714 §14.2).
let DTLS_SRTP_AES128_CM_HMAC_SHA1_80: u16 = 0x0001;
let DTLS_SRTP_AES128_CM_HMAC_SHA1_32: u16 = 0x0002;
let DTLS_SRTP_AEAD_AES_128_GCM: u16 = 0x0007;
let DTLS_SRTP_AEAD_AES_256_GCM: u16 = 0x0008;

// A profile's master key and master salt lengths; 0, 0 for one unknown.
fn dtls_srtp_key_lengths(profile: u16) -> i64, i64 {
    if profile == DTLS_SRTP_AES128_CM_HMAC_SHA1_80 || profile == DTLS_SRTP_AES128_CM_HMAC_SHA1_32 { return 16, 14; }
    if profile == DTLS_SRTP_AEAD_AES_128_GCM { return 16, 12; }
    if profile == DTLS_SRTP_AEAD_AES_256_GCM { return 32, 12; }
    return 0, 0;
}

// --- Messages and fragments --------------------------------------------------------

// A whole handshake message: its header says one fragment, at 0, of all
// of it, as the transcript hashes it (§4.2.6).
fn dtls_hs_message(ty: u8, seq: i64, body: const u8[:]) -> u8[>..] {
    var m: u8[>..] = [];
    m.push(ty);
    dtls_put_u24(m, body.len);
    dtls_put_u16(m, seq);
    dtls_put_u24(m, 0);
    dtls_put_u24(m, body.len);
    m.append(body);
    return m;
}

// A fragment's header.
struct DtlsFrag { ty: u8, len: i64, seq: i64, off: i64, flen: i64 }

// The fragment at p[at..]: false when its header is cut short, its bytes
// run past the record, or it lies outside its message.
fn dtls_read_frag(p: const u8[:], at: i64) -> DtlsFrag, bool {
    var f = DtlsFrag { ty: 0, len: 0, seq: 0, off: 0, flen: 0 };
    if p.len - at < DTLS_HS_HEADER_LEN { return f, false; }
    var r = DtlsRd { pos: at, end: p.len, bad: false };
    f.ty = dtls_get_u8(r, p) as! u8;
    f.len = dtls_get_u24(r, p);
    f.seq = dtls_get_u16(r, p);
    f.off = dtls_get_u24(r, p);
    f.flen = dtls_get_u24(r, p);
    let ok = at + DTLS_HS_HEADER_LEN + f.flen <= p.len && f.off + f.flen <= f.len;
    return f, ok;
}

// One message in reassembly: its type, length and the epoch of its
// records; the bytes that have come, as ranges [start, end), sorted and
// apart.
struct DtlsSlot {
    used: bool, seq: i64, ty: u8, len: i64, epoch: u16,
    ranges: i64[..32],
    body: u8[..16384],
}

fn dtls_slot() -> DtlsSlot { DtlsSlot { used: false, seq: 0, ty: 0, len: 0, epoch: 0, ranges: [], body: [] } }

// Adds a fragment (data is its bytes) to its message's slot: false when
// it contradicts what came before (another type, length or epoch) or
// would split the message into too many pieces; it is then dropped.
fn dtls_slot_add(s: DtlsSlot&, f: const DtlsFrag&, epoch: u16, data: const u8[:]) -> bool {
    if !s.used {
        if f.len > DTLS_MAX_MESSAGE { return false; }
        s.used = true;
        s.seq = f.seq;
        s.ty = f.ty;
        s.len = f.len;
        s.epoch = epoch;
        s.ranges.clear();
        s.body.clear();
        s.body.resize(f.len, 0);
    } else if s.seq != f.seq || s.ty != f.ty || s.len != f.len || s.epoch != epoch {
        return false;
    }
    if f.flen == 0 { return true; }
    // Merge [a, b) into the ranges.
    var a = f.off;
    var b = f.off + f.flen;
    var merged: i64[..32] = [];
    var placed = false;
    var i = 0;
    while i < s.ranges.len {
        let x = s.ranges[i];
        let y = s.ranges[i + 1];
        if y < a {
            merged.push(x); merged.push(y);
        } else if b < x {
            if !placed { merged.push(a); merged.push(b); placed = true; }
            merged.push(x); merged.push(y);
        } else {
            a = ::min(a, x);
            b = ::max(b, y);
        }
        i += 2;
    }
    if !placed {
        if merged.len + 2 > merged.cap { return false; }
        merged.push(a); merged.push(b);
    }
    if merged.len > 2 * DTLS_MAX_RANGES { return false; }
    for k in f.flen { s.body[f.off + k] = data[k]; }
    s.ranges = merged;
    return true;
}

fn dtls_slot_complete(s: const DtlsSlot&) -> bool {
    s.used && (s.len == 0 || (s.ranges.len == 2 && s.ranges[0] == 0 && s.ranges[1] == s.len))
}

// --- ClientHello (RFC 6347 §4.2.1, RFC 5246 §7.4.1.2) ---------------------------------------

// A ClientHello's fields, as readers into its body, and the extensions
// a WebRTC server looks at.
struct DtlsHello {
    version: i64, random: DtlsRd, sid: DtlsRd, cookie: DtlsRd, suites: DtlsRd, comp: DtlsRd,
    exts_at: i64,
    has_groups: bool, groups: DtlsRd,
    has_points: bool, points: DtlsRd,
    has_schemes: bool, schemes: DtlsRd,
    ems: bool, has_reneg: bool, reneg_empty: bool,
    has_srtp: bool, srtp: DtlsRd, srtp_mki: DtlsRd,
}

fn dtls_empty_rd() -> DtlsRd { DtlsRd { pos: 0, end: 0, bad: false } }

// Parses a ClientHello's body: false when it is malformed, an extension
// is repeated, or a list WebRTC needs is of odd length.
fn dtls_parse_client_hello(m: const u8[:]) -> DtlsHello, bool {
    let e = dtls_empty_rd();
    var h = DtlsHello { version: 0, random: e, sid: e, cookie: e, suites: e, comp: e, exts_at: 0,
                        has_groups: false, groups: e, has_points: false, points: e, has_schemes: false, schemes: e,
                        ems: false, has_reneg: false, reneg_empty: false, has_srtp: false, srtp: e, srtp_mki: e };
    var r = dtls_rd(m);
    h.version = dtls_get_u16(r, m);
    h.random = dtls_get_bytes(r, 32);
    h.sid = dtls_get_vec(r, m, 1);
    h.cookie = dtls_get_vec(r, m, 1);
    h.suites = dtls_get_vec(r, m, 2);
    h.comp = dtls_get_vec(r, m, 1);
    h.exts_at = r.pos;
    if r.bad || h.sid.end - h.sid.pos > 32 || (h.suites.end - h.suites.pos) % 2 != 0 || h.suites.end == h.suites.pos {
        return h, false;
    }
    if r.pos == r.end { return h, true; }
    var exts = dtls_get_vec(r, m, 2);
    if !dtls_done(r) { return h, false; }
    var seen: i64[..64] = [];
    while exts.pos < exts.end {
        let ty = dtls_get_u16(exts, m);
        var x = dtls_get_vec(exts, m, 2);
        if exts.bad { return h, false; }
        for s in seen { if s == ty { return h, false; } }
        if seen.len < seen.cap { seen.push(ty); }
        if ty == DTLS_EXT_SUPPORTED_GROUPS {
            h.has_groups = true;
            h.groups = dtls_get_vec(x, m, 2);
            if (h.groups.end - h.groups.pos) % 2 != 0 { return h, false; }
        } else if ty == DTLS_EXT_EC_POINT_FORMATS {
            h.has_points = true;
            h.points = dtls_get_vec(x, m, 1);
        } else if ty == DTLS_EXT_SIGNATURE_ALGORITHMS {
            h.has_schemes = true;
            h.schemes = dtls_get_vec(x, m, 2);
            if (h.schemes.end - h.schemes.pos) % 2 != 0 { return h, false; }
        } else if ty == DTLS_EXT_EXTENDED_MASTER_SECRET {
            h.ems = true;
        } else if ty == DTLS_EXT_RENEGOTIATION_INFO {
            h.has_reneg = true;
            let rc = dtls_get_vec(x, m, 1);
            h.reneg_empty = rc.end == rc.pos;
        } else if ty == DTLS_EXT_USE_SRTP {
            h.has_srtp = true;
            h.srtp = dtls_get_vec(x, m, 2);
            h.srtp_mki = dtls_get_vec(x, m, 1);
            if (h.srtp.end - h.srtp.pos) % 2 != 0 { return h, false; }
        } else {
            x.pos = x.end;
        }
        if !dtls_done(x) { return h, false; }
    }
    return h, true;
}

// Whether a list of u16s (a reader over m) holds v.
fn dtls_in_u16_list(m: const u8[:], list: DtlsRd, v: i64) -> bool {
    var l = list;
    while l.pos + 1 < l.end { if dtls_get_u16(l, m) == v { return true; } }
    return false;
}

// The stateless cookie (§4.2.1): HMAC-SHA256 under the server's secret
// of the client's address and the ClientHello's parameters, everything
// but the cookie and the extensions, which RFC 6347 lets the second
// ClientHello change. So a ClientHello with a cookie that verifies comes
// from that address and repeats the first's random, session ID, suites
// and compression.
fn dtls_cookie(secret: const u8[:], addr: const u8[:], m: const u8[:], h: const DtlsHello&) -> u8[>..] {
    var msg: u8[>..] = [];
    dtls_put_u16(msg, addr.len);
    msg.append(addr);
    msg.append(m[..h.cookie.pos - 1]);
    msg.append(m[h.cookie.end..h.exts_at]);
    return bignum::hmac(256, secret, msg);
}

fn dtls_cookie_ok(secret: const u8[:], addr: const u8[:], m: const u8[:], h: const DtlsHello&) -> bool {
    let want = dtls_cookie(secret, addr, m, h);
    let got = m[h.cookie.pos..h.cookie.end];
    return got.len == want.len && bignum::ct_eq_bytes(want, got) == 1;
}
