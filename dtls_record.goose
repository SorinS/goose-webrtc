// webrtc.dtls_record: DTLS 1.2's record layer (RFC 6347 §4.1): the
// 13-byte header with its epoch and 48-bit sequence number, records
// protected by the AEADs of the WebRTC suites (AES-GCM with its explicit
// nonce, RFC 5288; ChaCha20-Poly1305, RFC 7905), and the anti-replay
// window (§4.1.2.6). Pure functions over bytes: webrtc.dtls keeps the
// state. Also the readers and writers of TLS's vectors that the
// handshake messages are made of.

namespace webrtc;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.tls;
import crypto.bignum;
import crypto.bignum.gcm;
import crypto.bignum.chacha20;
import crypto.bignum.ct;

let DTLS_VERSION: u16 = 0xfefd;          // DTLS 1.2, on the wire
let DTLS_VERSION_10: u16 = 0xfeff;       // DTLS 1.0, which a first ClientHello's record and HelloVerifyRequest may say
let DTLS_HEADER_LEN: i64 = 13;
let DTLS_MAX_SEQ: u64 = 0xffffffffffff;  // 2^48 - 1: a connection that reaches it ends
let DTLS_MAX_PLAINTEXT: i64 = 16384;

// --- Writing and reading vectors ---------------------------------------------

fn dtls_put_u16(out: u8[>..]&, v: i64) { out.push((v >> 8) as! u8); out.push(v as! u8); }
fn dtls_put_u24(out: u8[>..]&, v: i64) { out.push((v >> 16) as! u8); out.push((v >> 8) as! u8); out.push(v as! u8); }

// A vector's length field of n bytes, patched by dtls_end_vec once its
// contents are appended.
fn dtls_begin_vec(out: u8[>..]&, n: i64) -> i64 {
    let mark = out.len;
    for i in n { out.push(0); }
    return mark;
}

fn dtls_end_vec(out: u8[>..]&, mark: i64, n: i64) {
    let len = out.len - mark - n;
    for i in n { out[mark + i] = (len >> (8 * (n - 1 - i))) as! u8; }
}

// A reader over [pos, end) of a message; `bad` sticks once it overruns.
struct DtlsRd { pos: i64, end: i64, bad: bool }

fn dtls_rd(m: const u8[:]) -> DtlsRd { DtlsRd { pos: 0, end: m.len, bad: false } }

fn dtls_get_u8(r: DtlsRd&, m: const u8[:]) -> i64 {
    if r.pos + 1 > r.end { r.bad = true; return 0; }
    r.pos++;
    return m[r.pos - 1];
}

fn dtls_get_u16(r: DtlsRd&, m: const u8[:]) -> i64 { let a = dtls_get_u8(r, m); return a << 8 | dtls_get_u8(r, m); }
fn dtls_get_u24(r: DtlsRd&, m: const u8[:]) -> i64 { let a = dtls_get_u16(r, m); return a << 8 | dtls_get_u8(r, m); }

// The next n bytes as a sub-reader.
fn dtls_get_bytes(r: DtlsRd&, n: i64) -> DtlsRd {
    if n < 0 || r.pos + n > r.end { r.bad = true; return DtlsRd { pos: r.end, end: r.end, bad: true }; }
    let sub = DtlsRd { pos: r.pos, end: r.pos + n, bad: false };
    r.pos += n;
    return sub;
}

// A vector with an n-byte length.
fn dtls_get_vec(r: DtlsRd&, m: const u8[:], n: i64) -> DtlsRd {
    var len = 0;
    for i in n { len = len << 8 | dtls_get_u8(r, m); }
    if r.bad { return DtlsRd { pos: r.end, end: r.end, bad: true }; }
    return dtls_get_bytes(r, len);
}

fn dtls_done(r: const DtlsRd&) -> bool { !r.bad && r.pos == r.end }

// --- Headers -------------------------------------------------------------------

// A record's header: content type, version, epoch, sequence number,
// length of what follows.
struct DtlsHeader { ctype: u8, version: u16, epoch: u16, seq: u64, len: i64 }

fn dtls_put_header(out: u8[>..]&, ctype: u8, version: u16, epoch: u16, seq: u64, len: i64) {
    out.push(ctype);
    dtls_put_u16(out, version);
    dtls_put_u16(out, epoch);
    for i in 6 { out.push((seq >> (40 - 8 * i)) as! u8); }
    dtls_put_u16(out, len);
}

// The header of the record at d[at..]: false when it is cut short or
// claims more than the datagram has (the rest of the datagram is then
// dropped, RFC 6347 §4.1.2.7), or names no DTLS version.
fn dtls_read_header(d: const u8[:], at: i64) -> DtlsHeader, bool {
    var h = DtlsHeader { ctype: 0, version: 0, epoch: 0, seq: 0, len: 0 };
    if d.len - at < DTLS_HEADER_LEN { return h, false; }
    h.ctype = d[at];
    h.version = (d[at + 1] as u16) << 8 | d[at + 2];
    h.epoch = (d[at + 3] as u16) << 8 | d[at + 4];
    var s: u64 = 0;
    for i in 6 { s = s << 8 | d[at + 5 + i]; }
    h.seq = s;
    h.len = (d[at + 11] as i64) << 8 | d[at + 12];
    let ok = at + DTLS_HEADER_LEN + h.len <= d.len && d[at + 1] == 0xfe;
    return h, ok;
}

// A plaintext record (epoch 0, or change_cipher_spec).
fn dtls_plain_record(out: u8[>..]&, ctype: u8, version: u16, epoch: u16, seq: u64, payload: const u8[:]) {
    dtls_put_header(out, ctype, version, epoch, seq, payload.len);
    out.append(payload);
}

// --- Protection -------------------------------------------------------------------

// One direction's AEAD: the key (expanded once for AES-GCM), and the
// fixed IV: AES-GCM's 4-byte salt or ChaCha20-Poly1305's 12 bytes.
struct DtlsKeys { aead: i64, key: u8[..32], iv: u8[12], gcm: bignum::AesGcm }

fn dtls_keys(aead: i64, key: const u8[:], iv: const u8[:]) -> DtlsKeys {
    var k = DtlsKeys { aead: aead, key: [], iv: [0; 12], gcm: bignum::aes_gcm_init(key) };
    k.key.append(key);
    for i in iv.len { k.iv[i] = iv[i]; }
    return k;
}

fn dtls_no_keys() -> DtlsKeys {
    let zero: u8[16] = [0; 16];
    return dtls_keys(tls::AEAD_AES_GCM, zero, "");
}

fn dtls_wipe_keys(k: DtlsKeys&) {
    bignum::ct_zeroize(k.key);
    bignum::ct_zeroize(k.iv);
    bignum::aes_gcm_zeroize(k.gcm);
}

// What protection adds to a record's payload: AES-GCM's explicit nonce and
// tag, ChaCha20-Poly1305's tag.
fn dtls_overhead(k: const DtlsKeys&) -> i64 { if k.aead == tls::AEAD_AES_GCM { 24 } else { 16 } }

// The additional data (RFC 5246 §6.2.3.3, RFC 6347 §4.1.2.1): epoch and
// sequence number, type, version, plaintext length.
fn dtls_aad(ctype: u8, version: u16, epoch: u16, seq: u64, len: i64) -> u8[13] {
    var a: u8[13] = [0; 13];
    a[0] = (epoch >> 8) as! u8;
    a[1] = epoch as! u8;
    for i in 6 { a[2 + i] = (seq >> (40 - 8 * i)) as! u8; }
    a[8] = ctype;
    a[9] = (version >> 8) as! u8;
    a[10] = version as! u8;
    a[11] = (len >> 8) as! u8;
    a[12] = len as! u8;
    return a;
}

// ChaCha20-Poly1305's nonce: the IV xor the epoch and sequence number,
// right-aligned (RFC 7905 §2).
fn dtls_chacha_nonce(k: const DtlsKeys&, epoch: u16, seq: u64) -> u8[12] {
    var n = k.iv;
    let s: u64 = (epoch as u64) << 48 | seq;
    for i in 8 { n[4 + i] ^= (s >> (56 - 8 * i)) as! u8; }
    return n;
}

// A protected record of type ctype at (epoch, seq), appended to out.
// AES-GCM's explicit nonce is the epoch and sequence number, as pion,
// OpenSSL and Go send it.
fn dtls_seal_record(out: u8[>..]&, k: const DtlsKeys&, ctype: u8, epoch: u16, seq: u64, payload: const u8[:]) {
    let aad = dtls_aad(ctype, DTLS_VERSION, epoch, seq, payload.len);
    dtls_put_header(out, ctype, DTLS_VERSION, epoch, seq, payload.len + dtls_overhead(k));
    var nonce: u8[12] = [0; 12];
    if k.aead == tls::AEAD_AES_GCM {
        for i in 4 { nonce[i] = k.iv[i]; }
        for i in 8 { nonce[4 + i] = aad[i]; }
        out.append(nonce[4..]);
    } else {
        nonce = dtls_chacha_nonce(k, epoch, seq);
    }
    let start = out.len;
    out.append(payload);
    let tag = if k.aead == tls::AEAD_AES_GCM { bignum::aes_gcm_encrypt(k.gcm, nonce, aad, out[start..]) }
              else { bignum::chacha20_poly1305_encrypt(k.key, nonce, aad, out[start..]) };
    out.append(tag);
}

// Opens a protected record (the whole of it, header included): the
// plaintext, and false when it does not authenticate.
fn dtls_open_record(k: const DtlsKeys&, h: const DtlsHeader&, rec: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let explicit = if k.aead == tls::AEAD_AES_GCM { 8 } else { 0 };
    if h.len < explicit + 16 || h.len - explicit - 16 > DTLS_MAX_PLAINTEXT { return out, false; }
    let body = rec[DTLS_HEADER_LEN..];
    out.append(body[explicit..body.len - 16]);
    let aad = dtls_aad(h.ctype, h.version, h.epoch, h.seq, out.len);
    var nonce: u8[12] = [0; 12];
    if explicit > 0 {
        for i in 4 { nonce[i] = k.iv[i]; }
        for i in 8 { nonce[4 + i] = body[i]; }
    } else {
        nonce = dtls_chacha_nonce(k, h.epoch, h.seq);
    }
    let tag = body[body.len - 16..];
    let ok = if k.aead == tls::AEAD_AES_GCM { bignum::aes_gcm_decrypt(k.gcm, nonce, aad, out, tag) }
             else { bignum::chacha20_poly1305_decrypt(k.key, nonce, aad, out, tag) };
    if !ok { out.clear(); }
    return out, ok;
}

// --- Anti-replay (RFC 6347 §4.1.2.6, after RFC 4303 §3.4.3) ------------------------

// The highest sequence number taken in an epoch, and a bitmap of those
// below it within the window: bit i is (top - i).
struct DtlsReplay { top: u64, seen: u64, any: bool }

fn dtls_replay() -> DtlsReplay { DtlsReplay { top: 0, seen: 0, any: false } }

// Whether seq is new: above everything taken, or within the window
// (size 1 to 64) and not yet taken. Checked before the record is opened,
// and marked (dtls_replay_mark) only once it authenticates.
fn dtls_replay_fresh(r: const DtlsReplay&, seq: u64, window: i64) -> bool {
    if !r.any || seq > r.top { return true; }
    let back = r.top - seq;
    if back >= window as u64 { return false; }
    return (r.seen >> back) & 1 == 0;
}

fn dtls_replay_mark(r: DtlsReplay&, seq: u64) {
    if !r.any {
        r.any = true;
        r.top = seq;
        r.seen = 1;
        return;
    }
    if seq > r.top {
        let shift = seq - r.top;
        r.seen = if shift >= 64 { 0 } else { r.seen << shift };
        r.seen |= 1;
        r.top = seq;
    } else {
        let back = r.top - seq;
        if back < 64 { r.seen |= (1 as u64) << back; }
    }
}
