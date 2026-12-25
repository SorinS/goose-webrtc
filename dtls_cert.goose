// webrtc.dtls_cert: WebRTC's certificates (RFC 8827 §6.5, RFC 8122): a
// self-signed ECDSA P-256 certificate made per peer connection, its
// fingerprint in SDP's form ("sha-256 AB:CD:..."), and the check of a
// peer's certificate against the fingerprint its SDP gave. No chain is
// validated: the fingerprint, carried by the signalling, is what
// authenticates the peer.

namespace webrtc;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum;
import crypto.bignum.hmac;
import crypto.bignum.ct;
import crypto.asn1;
import crypto.x509;
import crypto.x509.keys;
import crypto.x509.create;

// A certificate (DER) and its private key.
struct DtlsCertificate { der: u8[..8192], key: x509::PrivateKey }

fn dtls_no_certificate() -> DtlsCertificate { DtlsCertificate { der: [], key: x509::empty_key() } }

// A fresh self-signed certificate on a new P-256 key, as pion's
// GenerateSelfSigned and the browsers make them: subject CN=WebRTC, a
// random serial, valid from a day ago for 30 days.
fn dtls_generate_certificate() -> DtlsCertificate {
    let k = x509::generate_key(x509::KEY_EC_P256);
    let now = time_ns() / 1000000000;
    var t, ok = x509::template("CN=WebRTC", now - 86400, now + 30 * 86400);
    t.key_usage = x509::KU_DIGITAL_SIGNATURE;
    let der, e = x509::create_certificate(t, x509::marshal_public_key(k), k);
    assert(ok && e == x509::OK);
    var c = DtlsCertificate { der: [], key: k };
    c.der.append(der);
    return c;
}

// A certificate from its DER and its private key's (PKCS #8, SEC 1 or
// PKCS #1): false when either does not parse or the key is not the
// certificate's.
fn dtls_certificate(der: const u8[:], key_der: const u8[:]) -> DtlsCertificate, bool {
    var c = dtls_no_certificate();
    let k, ek = x509::parse_private_key(key_der);
    let cert, e = x509::parse(der);
    if ek != x509::OK || e != x509::OK || der.len > c.der.cap { return c, false; }
    if x509::marshal_public_key(k) != cert.der[cert.spki.start..cert.spki.end] { return c, false; }
    c.der.append(der);
    c.key = k;
    return c, true;
}

let DTLS_HEX: const u8[:] = "0123456789ABCDEF";

// The fingerprint of a certificate (DER) by a hash: SDP's
// "sha-256 AB:CD:..." (RFC 8122 §5), the hex in upper case.
fn dtls_fingerprint(der: const u8[:], alg: const u8[:] = "sha-256") -> u8[>..] {
    var out: u8[>..] = [];
    let bits = dtls_fingerprint_bits(alg);
    if bits == 0 { return out; }
    out.append(alg);
    out.push(' ');
    let d = bignum::hash_bits(bits, der);
    for i in d.len {
        if i > 0 { out.push(':'); }
        out.push(DTLS_HEX[(d[i] >> 4) as i64]);
        out.push(DTLS_HEX[(d[i] & 15) as i64]);
    }
    return out;
}

// The hash of a fingerprint's algorithm name (RFC 8122 §5, any case); 0
// for one not known. MD5 and MD2, which RFC 8122 also names, are refused.
fn dtls_fingerprint_bits(alg: const u8[:]) -> i64 {
    var a: u8[..16] = [];
    if alg.len > a.cap { return 0; }
    for ch in alg { a.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
    if a == "sha-1" { return 160; }
    if a == "sha-224" { return 224; }
    if a == "sha-256" { return 256; }
    if a == "sha-384" { return 384; }
    if a == "sha-512" { return 512; }
    return 0;
}

fn dtls_hex_value(ch: u8) -> i64 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    if ch >= 'a' && ch <= 'f' { return ch - 'a' + 10; }
    if ch >= 'A' && ch <= 'F' { return ch - 'A' + 10; }
    return -1;
}

// Whether a certificate (DER) has the fingerprint SDP gave for it, an
// a=fingerprint value such as "sha-256 AB:CD:..." (the algorithm and the
// hex in any case); compared in constant time.
fn dtls_fingerprint_matches(der: const u8[:], fingerprint: const u8[:]) -> bool {
    var sp = -1;
    for i in fingerprint.len { if sp < 0 && fingerprint[i] == ' ' { sp = i; } }
    if sp <= 0 { return false; }
    let bits = dtls_fingerprint_bits(fingerprint[..sp]);
    if bits == 0 || der.len == 0 { return false; }
    var hex = fingerprint[sp + 1..];
    while hex.len > 0 && hex[0] == ' ' { hex = hex[1..]; }
    while hex.len > 0 && (hex[hex.len - 1] == ' ' || hex[hex.len - 1] == '\r' || hex[hex.len - 1] == '\n') { hex = hex[..hex.len - 1]; }
    let want = bignum::hash_bits(bits, der);
    // n bytes are 3n - 1 characters: two hex digits each, colons between.
    if hex.len != 3 * want.len - 1 { return false; }
    var got: u8[>..] = [];
    for i in want.len {
        let hi = dtls_hex_value(hex[3 * i]);
        let lo = dtls_hex_value(hex[3 * i + 1]);
        if hi < 0 || lo < 0 || (i + 1 < want.len && hex[3 * i + 2] != ':') { return false; }
        got.push((hi << 4 | lo) as! u8);
    }
    return bignum::ct_eq_bytes(want, got) == 1;
}
