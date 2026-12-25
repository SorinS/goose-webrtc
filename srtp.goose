// webrtc.srtp: SRTP and SRTCP (RFC 3711) with the AES-GCM transforms of RFC
// 7714, after Go's pion/srtp: the four protection profiles DTLS-SRTP
// offers in WebRTC (RFC 5764 §4.1.2, RFC 7714 §14),
//
//   0x0001 SRTP_AES128_CM_HMAC_SHA1_80   AES-CM, HMAC-SHA1 tag of 10 bytes
//   0x0002 SRTP_AES128_CM_HMAC_SHA1_32   the same, 4 bytes on RTP (10 on RTCP)
//   0x0007 SRTP_AEAD_AES_128_GCM         AES-GCM, 16-byte tag
//   0x0008 SRTP_AEAD_AES_256_GCM
//
// A master key and salt (from the DTLS exporter: srtp_split_exporter)
// give a context's session keys through the AES-CM PRF, with key
// derivation rate 0 (§4.3): labels 0-2 for SRTP, 3-5 for SRTCP. A
// context protects or opens packets in place and keeps, per SSRC, the
// rollover counter (estimated from the sequence numbers as in Appendix A)
// or the SRTCP index, and a replay window over the packets it has opened
// (64 by default, as pion's WebRTC sets it, up to 1024; 0 turns it off).
// State for an SSRC is made only by a packet that authenticates; past 64
// SSRCs the least recently used is dropped.
//
// The SRTCP index is counted before use, as pion counts it: the first
// packet a context protects for an SSRC carries index 1
// (srtp_set_srtcp_index sets where it goes on from).

namespace webrtc;

import std;
import webrtc;
import rtp;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.aes;
import crypto.bignum.gcm;
import crypto.bignum.sha1;
import crypto.bignum.ct;

// DTLS-SRTP protection profiles (RFC 5764 §4.1.2, RFC 7714 §14).
let SRTP_AES128_CM_HMAC_SHA1_80: u16 = 0x0001;
let SRTP_AES128_CM_HMAC_SHA1_32: u16 = 0x0002;
let SRTP_AEAD_AES_128_GCM: u16 = 0x0007;
let SRTP_AEAD_AES_256_GCM: u16 = 0x0008;

// The TLS exporter label of DTLS-SRTP's keying material (RFC 5764 §4.2).
let SRTP_EXPORTER_LABEL: const u8[:] = "EXTRACTOR-dtls_srtp";

// Key derivation labels (RFC 3711 §4.3.2).
let SRTP_LABEL_RTP_KEY: u8 = 0;
let SRTP_LABEL_RTP_AUTH: u8 = 1;
let SRTP_LABEL_RTP_SALT: u8 = 2;
let SRTP_LABEL_RTCP_KEY: u8 = 3;
let SRTP_LABEL_RTCP_AUTH: u8 = 4;
let SRTP_LABEL_RTCP_SALT: u8 = 5;

let SRTP_MAX_SSRCS: i64 = 64;
let SRTP_MAX_REPLAY_WINDOW: i64 = 1024;
let SRTP_DEFAULT_REPLAY_WINDOW: i64 = 64;
let SRTP_MAX_ROC: u32 = 0xffffffff;
let SRTCP_MAX_INDEX: u32 = 0x7fffffff;

fn srtp_profile_known(p: u16) -> bool {
    p == SRTP_AES128_CM_HMAC_SHA1_80 || p == SRTP_AES128_CM_HMAC_SHA1_32 ||
    p == SRTP_AEAD_AES_128_GCM || p == SRTP_AEAD_AES_256_GCM
}

fn srtp_profile_name(p: u16) -> const u8[:] {
    if p == SRTP_AES128_CM_HMAC_SHA1_80 { return "SRTP_AES128_CM_HMAC_SHA1_80"; }
    if p == SRTP_AES128_CM_HMAC_SHA1_32 { return "SRTP_AES128_CM_HMAC_SHA1_32"; }
    if p == SRTP_AEAD_AES_128_GCM { return "SRTP_AEAD_AES_128_GCM"; }
    if p == SRTP_AEAD_AES_256_GCM { return "SRTP_AEAD_AES_256_GCM"; }
    return "unknown";
}

fn srtp_is_aead(p: u16) -> bool { p == SRTP_AEAD_AES_128_GCM || p == SRTP_AEAD_AES_256_GCM }

// The master key's and master salt's lengths (0 for an unknown profile).
fn srtp_key_len(p: u16) -> i64 {
    if p == SRTP_AEAD_AES_256_GCM { return 32; }
    return if srtp_profile_known(p) { 16 } else { 0 };
}

fn srtp_salt_len(p: u16) -> i64 {
    if srtp_is_aead(p) { return 12; }
    return if srtp_profile_known(p) { 14 } else { 0 };
}

// What protection adds to an RTP packet (the tag), and to an RTCP one (the
// tag and the E flag with the SRTCP index).
fn srtp_rtp_overhead(p: u16) -> i64 {
    if srtp_is_aead(p) { return 16; }
    return if p == SRTP_AES128_CM_HMAC_SHA1_32 { 4 } else { 10 };
}

fn srtp_rtcp_overhead(p: u16) -> i64 { if srtp_is_aead(p) { 20 } else { 14 } }

// --- Keys from DTLS-SRTP (RFC 5764 §4.2) ----------------------------------------

// One direction's master key and salt.
struct SrtpMasterKeys { key: u8[..32] = [], salt: u8[..14] = [] }

// How many bytes of keying material to export with SRTP_EXPORTER_LABEL
// (and no context) for profile p: two keys and two salts.
fn srtp_exporter_len(p: u16) -> i64 { 2 * (srtp_key_len(p) + srtp_salt_len(p)) }

// The exporter's output split into the client's write keys and the
// server's: client_write_key, server_write_key, client_write_salt,
// server_write_salt, in that order. False when the profile is unknown or
// the material is not srtp_exporter_len(p) bytes.
fn srtp_split_exporter(p: u16, material: const u8[:]) -> SrtpMasterKeys, SrtpMasterKeys, bool {
    var client = SrtpMasterKeys { .. };
    var server = SrtpMasterKeys { .. };
    let k = srtp_key_len(p);
    let s = srtp_salt_len(p);
    if k == 0 || material.len != 2 * (k + s) { return client, server, false; }
    client.key.append(material[..k]);
    server.key.append(material[k..2 * k]);
    client.salt.append(material[2 * k..2 * k + s]);
    server.salt.append(material[2 * k + s..]);
    return client, server, true;
}

// The same as ours and the peer's: the keys this side protects with (its
// outgoing context) and the ones it opens the peer's packets with.
fn srtp_local_remote_keys(p: u16, material: const u8[:], is_client: bool) -> SrtpMasterKeys, SrtpMasterKeys, bool {
    let client, server, ok = srtp_split_exporter(p, material);
    if is_client { return client, server, ok; }
    return server, client, ok;
}

// --- Key derivation (RFC 3711 §4.3) ---------------------------------------------

// One stream's session keys: the cipher key, the salt and (AES-CM only)
// the authentication key.
struct SrtpSessionKeys { key: u8[..32] = [], salt: u8[..14] = [], auth: u8[..20] = [] }

// out = the AES-CM PRF's output for label, with key derivation rate 0:
// the keystream of the master key from the counter block master_salt
// (left-aligned, zero-padded to 16 bytes) with the label XORed into byte
// 7, where key_id = label || r ends when the salt is 14 bytes. A 12-byte
// GCM salt is padded the same way (RFC 7714 §11).
fn srtp_prf(master: const bignum::Aes&, master_salt: const u8[:], label: u8, out: u8[:]) {
    var x: u8[16] = [0; 16];
    for i in master_salt.len { x[i] = master_salt[i]; }
    x[7] ^= label;
    var ks: u8[48] = [0; 48];
    let n = (out.len + 15) / 16 * 16;
    bignum::aes_ctr(master, x, ks[..n]);
    for i in out.len { out[i] = ks[i]; }
}

// The session keys for SRTP (rtcp false: labels 0-2) or SRTCP (labels 3-5).
fn srtp_derive_keys(p: u16, master_key: const u8[:], master_salt: const u8[:], rtcp: bool) -> SrtpSessionKeys {
    let m = bignum::aes_init(master_key);
    let base: u8 = if rtcp { SRTP_LABEL_RTCP_KEY } else { SRTP_LABEL_RTP_KEY };
    var k = SrtpSessionKeys { .. };
    var buf: u8[32] = [0; 32];
    srtp_prf(m, master_salt, base, buf[..master_key.len]);
    k.key.append(buf[..master_key.len]);
    srtp_prf(m, master_salt, base + 2, buf[..srtp_salt_len(p)]);
    k.salt.append(buf[..srtp_salt_len(p)]);
    if !srtp_is_aead(p) {
        srtp_prf(m, master_salt, base + 1, buf[..20]);
        k.auth.append(buf[..20]);
    }
    var mm = m;
    bignum::aes_zeroize(mm);
    return k;
}

// --- Contexts -------------------------------------------------------------------

// One direction's cipher state: the AES key (GCM's hash key with it, for
// the AEAD profiles), the session salt, and HMAC-SHA1's inner and outer
// states after the padded key, so a tag hashes only the packet.
struct SrtpCipher {
    gcm: bignum::AesGcm,
    salt: u8[..14],
    ipad: bignum::Sha1,
    opad: bignum::Sha1,
}

fn srtp_cipher(k: const SrtpSessionKeys&) -> SrtpCipher {
    var c = SrtpCipher { gcm: bignum::aes_gcm_init(k.key), salt: [], ipad: bignum::sha1_init(), opad: bignum::sha1_init() };
    c.salt.append(k.salt);
    var kp: u8[64] = [0x36; 64];
    for i in k.auth.len { kp[i] ^= k.auth[i]; }
    bignum::sha1_update(c.ipad, kp);
    for i in 64 { kp[i] ^= 0x36 ^ 0x5c; }
    bignum::sha1_update(c.opad, kp);
    return c;
}

// HMAC-SHA1 over a || b.
fn srtp_hmac(c: const SrtpCipher&, a: const u8[:], b: const u8[:]) -> u8[20] {
    var s = c.ipad;
    bignum::sha1_update(s, a);
    bignum::sha1_update(s, b);
    let inner = bignum::sha1_final(s);
    var o = c.opad;
    bignum::sha1_update(o, inner);
    return bignum::sha1_final(o);
}

// What a context keeps per SSRC. For SRTP: index is the highest packet
// index seen, ROC << 16 | sequence number (started once a packet has
// set it). For SRTCP: index is the last index sent. latest and mask are
// the replay window over the indices opened: bit k of mask set when
// latest - k was.
struct SrtpSsrcState {
    ssrc: u32 = 0,
    started: bool = false,
    index: u64 = 0,
    latest: u64 = 0,
    mask: u64[16] = [0; 16],
    last_use: u64 = 0,
}

// The cipher of a context that cannot protect anything (SrtpContext { .. },
// or a failed srtp_context): zero keys and no salt, which srtp_usable
// refuses.
fn srtp_no_cipher() -> SrtpCipher {
    var key: u8[..32] = [];
    for i in 16 { key.push(0); }
    let k = SrtpSessionKeys { key: key, salt: [], auth: [] };
    return srtp_cipher(k);
}

// One direction's protection. SrtpContext { .. } is an unusable one, as a
// failed srtp_context returns: the SRTP functions refuse it (false).
struct SrtpContext {
    profile: u16 = 0,
    rtp: SrtpCipher = srtp_no_cipher(),
    rtcp: SrtpCipher = srtp_no_cipher(),
    srtp_window: i64 = SRTP_DEFAULT_REPLAY_WINDOW,
    srtcp_window: i64 = SRTP_DEFAULT_REPLAY_WINDOW,
    srtp_states: SrtpSsrcState[..64] = [],
    srtcp_states: SrtpSsrcState[..64] = [],
    clock: u64 = 0,
}

// Whether c can protect packets: a known profile and its keys, which a
// failed srtp_context does not have.
fn srtp_usable(c: const SrtpContext&) -> bool {
    return srtp_profile_known(c.profile) && c.rtp.salt.len == srtp_salt_len(c.profile)
        && c.rtcp.salt.len == srtp_salt_len(c.profile);
}

// A context from session keys already derived, for the RFCs' test vectors
// (pion's ...WithDerivedKeys). False for an unknown profile or keys of
// the wrong lengths.
fn srtp_context_from_session_keys(p: u16, rtp: const SrtpSessionKeys&, rtcp: const SrtpSessionKeys&) -> SrtpContext, bool {
    let ok = srtp_profile_known(p) && rtp.key.len == srtp_key_len(p) && rtcp.key.len == srtp_key_len(p) &&
             rtp.salt.len == srtp_salt_len(p) && rtcp.salt.len == srtp_salt_len(p) &&
             (srtp_is_aead(p) || (rtp.auth.len == 20 && rtcp.auth.len == 20));
    if !ok { return SrtpContext { .. }, false; }
    let c = SrtpContext { profile: p, rtp: srtp_cipher(rtp), rtcp: srtp_cipher(rtcp) };
    return c, true;
}

// A context for one direction from its master key and salt (pion's
// CreateContext). False for an unknown profile or a key or salt of the
// wrong length.
fn srtp_context(p: u16, master_key: const u8[:], master_salt: const u8[:]) -> SrtpContext, bool {
    if !srtp_profile_known(p) || master_key.len != srtp_key_len(p) || master_salt.len != srtp_salt_len(p) {
        let none = SrtpSessionKeys { .. };
        let c, ok = srtp_context_from_session_keys(0, none, none);
        return c, false;
    }
    let rtp = srtp_derive_keys(p, master_key, master_salt, false);
    let rtcp = srtp_derive_keys(p, master_key, master_salt, true);
    return srtp_context_from_session_keys(p, rtp, rtcp);
}

// Sets the replay windows of SRTP and SRTCP, in packets (0: no replay
// protection); false when either is negative or above 1024.
fn srtp_set_replay_window(c: SrtpContext&, srtp: i64, srtcp: i64) -> bool {
    if srtp < 0 || srtp > SRTP_MAX_REPLAY_WINDOW || srtcp < 0 || srtcp > SRTP_MAX_REPLAY_WINDOW { return false; }
    c.srtp_window = srtp;
    c.srtcp_window = srtcp;
    return true;
}

// The state for ssrc in states, or -1.
fn srtp_find(states: const SrtpSsrcState[:], ssrc: u32) -> i64 {
    for i in states.len { if states[i].ssrc == ssrc { return i; } }
    return -1;
}

// The state for ssrc in states, made if there is none: in a free slot, or
// in place of the least recently used.
fn srtp_slot(states: SrtpSsrcState[..64]&, ssrc: u32, now: u64) -> SrtpSsrcState& {
    var i = srtp_find(states, ssrc);
    if i < 0 {
        let fresh = SrtpSsrcState { ssrc: ssrc, .. };
        if states.len < SRTP_MAX_SSRCS {
            i = states.len;
            states.push(fresh);
        } else {
            i = 0;
            for j in states.len { if states[j].last_use < states[i].last_use { i = j; } }
            states[i] = fresh;
        }
    }
    states[i].last_use = now;
    return states[i];
}

// The SRTP or SRTCP state for ssrc, made if there is none.
fn srtp_state(c: SrtpContext&, rtcp: bool, ssrc: u32) -> SrtpSsrcState& {
    c.clock++;
    if rtcp { return srtp_slot(c.srtcp_states, ssrc, c.clock); }
    return srtp_slot(c.srtp_states, ssrc, c.clock);
}

// The state for ssrc as it is, or a fresh one: what a packet is checked
// against before it is known to be genuine.
fn srtp_peek(c: const SrtpContext&, rtcp: bool, ssrc: u32) -> SrtpSsrcState, bool {
    let i = if rtcp { srtp_find(c.srtcp_states, ssrc) } else { srtp_find(c.srtp_states, ssrc) };
    if i < 0 { return SrtpSsrcState { ssrc: ssrc, .. }, false; }
    return if rtcp { c.srtcp_states[i] } else { c.srtp_states[i] }, true;
}

// The rollover counter of ssrc's SRTP packets, and whether the context
// has seen it.
fn srtp_roc(c: const SrtpContext&, ssrc: u32) -> u32, bool {
    let s, found = srtp_peek(c, false, ssrc);
    return (s.index >> 16) as! u32, found;
}

// Sets ssrc's rollover counter, for a stream joined in the middle (RFC
// 3711 §3.3.1): the next packet's sequence number completes the index.
fn srtp_set_roc(c: SrtpContext&, ssrc: u32, roc: u32) {
    let s .= srtp_state(c, false, ssrc);
    s.index = (roc as u64) << 16;
    s.started = false;
}

// The last SRTCP index sent for ssrc, and whether there was one.
fn srtp_srtcp_index(c: const SrtpContext&, ssrc: u32) -> u32, bool {
    let s, found = srtp_peek(c, true, ssrc);
    return s.index as! u32, found;
}

// Sets the last SRTCP index sent for ssrc: the next packet carries index + 1.
fn srtp_set_srtcp_index(c: SrtpContext&, ssrc: u32, index: u32) {
    let s .= srtp_state(c, true, ssrc);
    s.index = index & SRTCP_MAX_INDEX;
}

// --- The rollover counter (RFC 3711 §3.3.1, Appendix A) -------------------------

// The ROC a packet with sequence number seq belongs to, guessed from the
// highest index seen (s_l and ROC of the RFC): the one that puts seq
// nearest to s_l. Also how far it moves the highest index, and whether
// it would take the ROC past 2^32 - 1. Before any packet has started the
// state, the ROC is the one set (or 0), and before 2^15 no ROC below 0 is
// guessed, as pion.
fn srtp_guess_roc(s: const SrtpSsrcState&, seq: u16) -> u32, i64, bool {
    let roc = (s.index >> 16) as! u32;
    let last = (s.index & 0xffff) as i64;
    let q = seq as i64;
    if !s.started { return roc, 0, false; }
    if s.index <= 32768 { return roc, q - last, false; }
    if last < 32768 {
        if q - last > 32768 { return roc - 1, q - last - 65536, false; }
        return roc, q - last, false;
    }
    if last - 32768 > q { return roc + 1, q - last + 65536, roc == SRTP_MAX_ROC; }
    return roc, q - last, false;
}

// Moves the highest index after a packet of guessed ROC and distance diff.
fn srtp_update_roc(s: SrtpSsrcState&, seq: u16, diff: i64) {
    if !s.started {
        s.index |= seq;
        s.started = true;
    } else if diff > 0 {
        s.index += diff as u64;
    }
}

// --- Replay protection (RFC 3711 §3.3.2) -----------------------------------------

fn srtp_mask_bit(s: const SrtpSsrcState&, k: u64) -> bool { (s.mask[(k / 64) as! i64] >> (k % 64)) & 1 != 0 }

// Whether index may be opened: not above the largest index (2^48 - 1 for
// SRTP, 2^31 - 1 for SRTCP), not behind the window, not seen in it.
fn srtp_replay_ok(s: const SrtpSsrcState&, window: i64, index: u64, max: u64) -> bool {
    if window == 0 { return true; }
    if index > max { return false; }
    if index <= s.latest {
        let d = s.latest - index;
        if d >= window as u64 || srtp_mask_bit(s, d) { return false; }
    }
    return true;
}

// Records index as opened, sliding the window forward past it if it is
// the newest.
fn srtp_replay_accept(s: SrtpSsrcState&, window: i64, index: u64) {
    if window == 0 { return; }
    if index > s.latest {
        let shift = ::min(index - s.latest, window as u64) as! i64;
        let words = shift / 64;
        let bits = (shift % 64) as! u64;
        var i = 15;
        while i >= 0 {
            var v: u64 = 0;
            if i - words >= 0 {
                v = s.mask[i - words] << bits;
                if bits > 0 && i - words - 1 >= 0 { v |= s.mask[i - words - 1] >> (64 - bits); }
            }
            s.mask[i] = v;
            i--;
        }
        s.latest = index;
    }
    let d = s.latest - index;
    s.mask[(d / 64) as! i64] |= (1 as u64) << (d % 64);
}

// --- Counter blocks and nonces ----------------------------------------------------

// AES-CM's counter block (RFC 3711 §4.1.1): the session salt, with the SSRC
// XORed in at bytes 4-7 and the packet index (ROC and sequence number,
// or for SRTCP the index's high and low bits) at 8-13; the block counter
// runs in the last two bytes.
fn srtp_cm_counter(salt: const u8[:], ssrc: u32, roc: u32, seq: u16) -> u8[16] {
    var iv: u8[16] = [0; 16];
    for i in 14 { iv[i] = salt[i]; }
    for i in 4 {
        iv[4 + i] ^= (ssrc >> (24 - 8 * i as! u32)) as! u8;
        iv[8 + i] ^= (roc >> (24 - 8 * i as! u32)) as! u8;
    }
    iv[12] ^= (seq >> 8) as! u8;
    iv[13] ^= seq as! u8;
    return iv;
}

// AES-GCM's nonces, XORed with the 12-byte salt: for SRTP (RFC 7714 §8.1)
// 00 00 || SSRC || ROC || SEQ; for SRTCP (§9.1) 00 00 || SSRC || 00 00 ||
// the 31-bit index, the E flag left out.
fn srtp_gcm_nonce(salt: const u8[:], ssrc: u32, mid: u32, low: u16) -> u8[12] {
    var iv: u8[12] = [0; 12];
    rtp_set32(iv, 2, ssrc);
    rtp_set32(iv, 6, mid);
    rtp_set16(iv, 10, low);
    for i in 12 { iv[i] ^= salt[i]; }
    return iv;
}

fn srtcp_gcm_nonce(salt: const u8[:], ssrc: u32, index: u32) -> u8[12] {
    var iv: u8[12] = [0; 12];
    rtp_set32(iv, 2, ssrc);
    rtp_set32(iv, 8, index);
    for i in 12 { iv[i] ^= salt[i]; }
    return iv;
}

// --- SRTP -----------------------------------------------------------------------------

// Protects the RTP packet in pkt in place: encrypts its payload (padding
// included) and appends the tag. False, with pkt unchanged, when pkt is
// not an RTP packet or the stream's ROC would wrap (the keys must change
// first).
fn srtp_encrypt_rtp(c: SrtpContext&, pkt: u8[>..]&) -> bool {
    if !srtp_usable(c) { return false; }
    let hl, ok = rtp_header_len(pkt);
    if !ok { return false; }
    let seq = rtp_be16(pkt, 2);
    let ssrc = rtp_be32(pkt, 8);
    let s .= srtp_state(c, false, ssrc);
    let roc, diff, overflow = srtp_guess_roc(s, seq);
    if overflow { return false; }
    srtp_update_roc(s, seq, diff);
    if srtp_is_aead(c.profile) {
        let nonce = srtp_gcm_nonce(c.rtp.salt, ssrc, roc, seq);
        let tag = bignum::aes_gcm_encrypt(c.rtp.gcm, nonce, pkt[..hl], pkt[hl..]);
        pkt.append(tag);
        return true;
    }
    bignum::aes_ctr(c.rtp.gcm.aes, srtp_cm_counter(c.rtp.salt, ssrc, roc, seq), pkt[hl..]);
    var r: u8[4] = [0; 4];
    rtp_set32(r, 0, roc);
    let tag = srtp_hmac(c.rtp, pkt, r);
    pkt.append(tag[..srtp_rtp_overhead(c.profile)]);
    return true;
}

// Opens the SRTP packet in pkt in place: checks the tag (and the replay
// window) and decrypts the payload. The RTP packet's length and true, it
// then being pkt[..length]; or false, the stream's state untouched, when
// pkt is too short, the tag does not check or the packet is a replay.
// Under AES-GCM a packet whose tag fails has its payload zeroed.
fn srtp_decrypt_rtp(c: SrtpContext&, pkt: u8[:]) -> i64, bool {
    if !srtp_usable(c) { return 0, false; }
    let tl = srtp_rtp_overhead(c.profile);
    let hl, ok = rtp_header_len(pkt);
    if !ok || pkt.len < hl + tl { return 0, false; }
    let seq = rtp_be16(pkt, 2);
    let ssrc = rtp_be32(pkt, 8);
    var s, found = srtp_peek(c, false, ssrc);
    let roc, diff, overflow = srtp_guess_roc(s, seq);
    let index = (roc as u64) << 16 | seq;
    if !srtp_replay_ok(s, c.srtp_window, index, 0xffffffffffff) { return 0, false; }
    let n = pkt.len - tl;
    if srtp_is_aead(c.profile) {
        let nonce = srtp_gcm_nonce(c.rtp.salt, ssrc, roc, seq);
        if !bignum::aes_gcm_decrypt(c.rtp.gcm, nonce, pkt[..hl], pkt[hl..n], pkt[n..]) { return 0, false; }
    } else {
        var r: u8[4] = [0; 4];
        rtp_set32(r, 0, roc);
        let want = srtp_hmac(c.rtp, pkt[..n], r);
        if bignum::ct_eq_bytes(want[..tl], pkt[n..]) == 0 { return 0, false; }
        bignum::aes_ctr(c.rtp.gcm.aes, srtp_cm_counter(c.rtp.salt, ssrc, roc, seq), pkt[hl..n]);
    }
    let st .= srtp_state(c, false, ssrc);
    srtp_replay_accept(st, c.srtp_window, index);
    srtp_update_roc(st, seq, diff);
    return n, true;
}

// --- SRTCP ----------------------------------------------------------------------------

// Protects the RTCP packet (or compound packet) in pkt in place: encrypts
// all but its first 8 bytes and appends the E flag with the next SRTCP
// index of the sender's SSRC (bytes 4-7) and the tag; for AES-GCM the tag
// comes before the index (RFC 7714 §17). False when pkt is shorter than
// 8 bytes or the index would pass 2^31 - 1.
fn srtp_encrypt_rtcp(c: SrtpContext&, pkt: u8[>..]&) -> bool {
    if !srtp_usable(c) { return false; }
    if pkt.len < 8 { return false; }
    let ssrc = rtp_be32(pkt, 4);
    let s .= srtp_state(c, true, ssrc);
    if s.index >= SRTCP_MAX_INDEX { return false; }
    s.index++;
    let index = s.index as! u32;
    var word: u8[4] = [0; 4];
    rtp_set32(word, 0, index | 0x80000000);
    if srtp_is_aead(c.profile) {
        var aad: u8[12] = [0; 12];
        for i in 8 { aad[i] = pkt[i]; }
        for i in 4 { aad[8 + i] = word[i]; }
        let nonce = srtcp_gcm_nonce(c.rtcp.salt, ssrc, index);
        let tag = bignum::aes_gcm_encrypt(c.rtcp.gcm, nonce, aad, pkt[8..]);
        pkt.append(tag);
        pkt.append(word);
        return true;
    }
    bignum::aes_ctr(c.rtcp.gcm.aes, srtp_cm_counter(c.rtcp.salt, ssrc, index >> 16, index as! u16), pkt[8..]);
    pkt.append(word);
    let tag = srtp_hmac(c.rtcp, pkt, "");
    pkt.append(tag[..10]);
    return true;
}

// Opens the SRTCP packet in pkt in place: the RTCP packet's length and
// true, it then being pkt[..length]; or false, nothing recorded, when pkt
// is too short, the tag does not check or the index is a replay (under
// AES-GCM its encrypted part is then zeroed). A packet sent unencrypted
// (E clear) is authenticated only.
fn srtp_decrypt_rtcp(c: SrtpContext&, pkt: u8[:]) -> i64, bool {
    if !srtp_usable(c) { return 0, false; }
    let aead = srtp_is_aead(c.profile);
    let tl: i64 = if aead { 16 } else { 10 };
    if pkt.len < 8 + 4 + tl { return 0, false; }
    let ssrc = rtp_be32(pkt, 4);
    let at = if aead { pkt.len - 4 } else { pkt.len - 4 - tl };     // the E flag and index
    let word = rtp_be32(pkt, at);
    let encrypted = word & 0x80000000 != 0;
    let index = word & SRTCP_MAX_INDEX;
    let s, found = srtp_peek(c, true, ssrc);
    if !srtp_replay_ok(s, c.srtcp_window, index, SRTCP_MAX_INDEX) { return 0, false; }
    var n: i64 = 0;
    if aead {
        n = at - 16;
        let nonce = srtcp_gcm_nonce(c.rtcp.salt, ssrc, index);
        if encrypted {
            var aad: u8[12] = [0; 12];
            for i in 8 { aad[i] = pkt[i]; }
            for i in 4 { aad[8 + i] = pkt[at + i]; }
            if !bignum::aes_gcm_decrypt(c.rtcp.gcm, nonce, aad, pkt[8..n], pkt[n..at]) { return 0, false; }
        } else {
            // All of the packet and the index are authenticated, nothing
            // encrypted (RFC 7714 §17.1).
            var aad: u8[>..] = [];
            aad.append(pkt[..n]);
            aad.append(pkt[at..]);
            var none: u8[0] = [];
            if !bignum::aes_gcm_decrypt(c.rtcp.gcm, nonce, aad, none, pkt[n..at]) { return 0, false; }
        }
    } else {
        n = at;
        let want = srtp_hmac(c.rtcp, pkt[..at + 4], "");
        if bignum::ct_eq_bytes(want[..10], pkt[at + 4..]) == 0 { return 0, false; }
        if encrypted {
            bignum::aes_ctr(c.rtcp.gcm.aes, srtp_cm_counter(c.rtcp.salt, ssrc, index >> 16, index as! u16), pkt[8..n]);
        }
    }
    let st .= srtp_state(c, true, ssrc);
    srtp_replay_accept(st, c.srtcp_window, index);
    return n, true;
}
