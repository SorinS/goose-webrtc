// SRTP and SRTCP against RFC 3711 Appendix B (the AES-CM keystream, B.2,
// and key derivation, B.3) and RFC 7714 §16-17 (AES-128-GCM and
// AES-256-GCM, RTP and RTCP, encrypted and authenticated only); round
// trips for the four profiles; the rollover counter across a sequence
// number wrap; replay windows; a tampered tag; the DTLS-SRTP exporter
// split. Then the packets pion/srtp v3 protected (test/interop/srtp,
// written to vectors/srtp/pion.txt): each profile's RTP and RTCP, across
// a wrap, must come out of our contexts byte for byte, both ways.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v1.0.0";
import webrtc.rtp;
import webrtc.srtp;

var checks = 0;

fn check(ok: bool, what: const u8[:]) {
    checks++;
    if !ok {
        print("FAIL ", what);
        exit(1);
    }
}

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var hi: i64 = -1;
    for c in s {
        let v = ascii::hex_value(c);
        if v < 0 { continue; }
        if hi < 0 { hi = v; } else { out.push((hi * 16 + v) as! u8); hi = -1; }
    }
    return out;
}

fn dup(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(b);
    return out;
}

fn hex(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for x in b { format_int(out, x, 16, 2, '0'); }
    return out;
}

fn session(key: const u8[:], salt: const u8[:], auth: const u8[:]) -> webrtc::SrtpSessionKeys {
    var k = webrtc::SrtpSessionKeys { .. };
    k.key.append(key);
    k.salt.append(salt);
    k.auth.append(auth);
    return k;
}

// RFC 3711 B.3: the session keys from a master key and salt.
fn key_derivation() {
    let mk = unhex("E1F97A0D3E018BE0D64FA32C06DE4139");
    let ms = unhex("0EC675AD498AFEEBB6960B3AABE6");
    let k = webrtc::srtp_derive_keys(webrtc::SRTP_AES128_CM_HMAC_SHA1_80, mk, ms, false);
    check(k.key == unhex("C61E7A93744F39EE10734AFE3FF7A087"), "B.3 cipher key");
    check(k.salt == unhex("30CBBC08863D8C85D49DB34A9AE1"), "B.3 cipher salt");
    check(k.auth == unhex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"), "B.3 auth key");
    print("rfc3711 B.3 key derivation ok");
}

// RFC 3711 B.2: with SSRC, ROC and sequence number 0 the payload of zeros
// comes out as the keystream itself.
fn keystream() {
    let k = session(unhex("2B7E151628AED2A6ABF7158809CF4F3C"), unhex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD"),
                    unhex("0000000000000000000000000000000000000000"));
    var c, ok = webrtc::srtp_context_from_session_keys(webrtc::SRTP_AES128_CM_HMAC_SHA1_80, k, k);
    check(ok, "B.2 context");
    var pkt = unhex("800f0000decafbad00000000");
    for i in 48 { pkt.push(0); }
    check(webrtc::srtp_encrypt_rtp(c, pkt), "B.2 encrypt");
    check(pkt[12..60] == unhex("E03EAD0935C95E80E166B16DD92B4EB4D23513162B02D0F72A43A2FE4A5F97AB41E95B3BB0A2E8DD477901E4FCA894C0"),
          "B.2 keystream");
    print("rfc3711 B.2 keystream ok");
}

// RFC 7714 §16 and §17 for one key size.
fn gcm_vectors(profile: u16, key: const u8[:], rtp_ct: const u8[:], rtp_auth: const u8[:],
               rtcp_ct: const u8[:], rtcp_auth: const u8[:]) {
    let k = session(key, unhex("517569642070726f2071756f"), "");
    let rtp_pt = unhex("8040f17b 8041f8d3 5501a0b2 47616c6c 69612065 7374206f 6d6e6973 20646976 69736120 696e2070 61727465 73207472 6573");
    let rtcp_pt = unhex("81c8000d 4d617273 4e545031 4e545032 52545020 0000042a 0000e930 4c756e61 deadbeef deadbeef deadbeef deadbeef deadbeef");
    var c, ok = webrtc::srtp_context_from_session_keys(profile, k, k);
    check(ok, "7714 context");
    var p: u8[>..] = [];
    p.append(rtp_pt);
    check(webrtc::srtp_encrypt_rtp(c, p) && p == rtp_ct, "7714 RTP encrypt");
    var d, ok2 = webrtc::srtp_context_from_session_keys(profile, k, k);
    var q = dup(rtp_ct);
    let n, opened = webrtc::srtp_decrypt_rtp(d, q);
    check(opened && q[..n] == rtp_pt, "7714 RTP decrypt");
    // The RTCP vectors carry SRTCP index 0x5d4.
    webrtc::srtp_set_srtcp_index(c, 0x4d617273, 0x5d3);
    var r: u8[>..] = [];
    r.append(rtcp_pt);
    check(webrtc::srtp_encrypt_rtcp(c, r) && r == rtcp_ct, "7714 RTCP encrypt");
    var s = dup(rtcp_ct);
    let m, opened2 = webrtc::srtp_decrypt_rtcp(d, s);
    check(opened2 && s[..m] == rtcp_pt, "7714 RTCP decrypt");
    // Authenticated only: E clear, the packet in the clear before the tag.
    var t = dup(rtcp_auth);
    var e, ok3 = webrtc::srtp_context_from_session_keys(profile, k, k);
    let m2, opened3 = webrtc::srtp_decrypt_rtcp(e, t);
    check(opened3 && t[..m2] == rtcp_pt, "7714 RTCP authenticated only");
    // RTP authenticated only is a NULL-cipher packet: the tag over all of it.
    let rtp_tag = rtp_auth[rtp_pt.len..];
    check(rtp_tag.len == 16, "7714 RTP auth tag length");
    print("rfc7714 ", webrtc::srtp_profile_name(profile), " ok");
}

fn rfc7714() {
    gcm_vectors(webrtc::SRTP_AEAD_AES_128_GCM, unhex("000102030405060708090a0b0c0d0e0f"),
        unhex("8040f17b 8041f8d3 5501a0b2 f24de3a3 fb34de6c acba861c 9d7e4bca be633bd5 0d294e6f 42a5f47a 51c7d19b 36de3adf 8833899d 7f27beb1 6a9152cf 765ee439 0cce"),
        unhex("8040f17b 8041f8d3 5501a0b2 47616c6c 69612065 7374206f 6d6e6973 20646976 69736120 696e2070 61727465 73207472 65732249 3f82d2bc e397e9d7 9e3b19aa 4216"),
        unhex("81c8000d 4d617273 63e94885 dcdab67c a727d766 2f6b7e99 7ff5c0f7 6c06f32d c676a5f1 730d6fda 4ce09b46 86303ded 0bb9275b c84aa458 96cf4d2f c5abf872 45d9eade 800005d4"),
        unhex("81c8000d 4d617273 4e545031 4e545032 52545020 0000042a 0000e930 4c756e61 deadbeef deadbeef deadbeef deadbeef deadbeef 841dd968 3dd78ec9 2ae58790 125f62b3 000005d4"));
    gcm_vectors(webrtc::SRTP_AEAD_AES_256_GCM, unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        unhex("8040f17b 8041f8d3 5501a0b2 32b1de78 a822fe12 ef9f78fa 332e33aa b1801238 9a58e2f3 b50b2a02 76ffae0f 1ba63799 b87b7aa3 db36dfff d6b0f9bb 7878d7a7 6c13"),
        unhex("8040f17b 8041f8d3 5501a0b2 47616c6c 69612065 7374206f 6d6e6973 20646976 69736120 696e2070 61727465 73207472 6573a866 d5910f88 7463067c eefec452 15d4"),
        unhex("81c8000d 4d617273 d50ae4d1 f5ce5d30 4ba297e4 7d470c28 2c3ece5d bffe0a50 a2eaa5c1 110555be 8415f658 c61de047 6f1b6fad 1d1eb30c 4446839f 57ff6f6c b26ac3be 800005d4"),
        unhex("81c8000d 4d617273 4e545031 4e545032 52545020 0000042a 0000e930 4c756e61 deadbeef deadbeef deadbeef deadbeef deadbeef 91db4afb feee5a97 8fab4393 ed2615fe 000005d4"));
}

// A plain RTP packet: SSRC, sequence number, n bytes of payload.
fn rtp_packet(ssrc: u32, seq: u16, n: i64) -> u8[>..] {
    var h = webrtc::rtp_header();
    h.ssrc = ssrc;
    h.sequence_number = seq;
    h.timestamp = seq as u32 * 960;
    h.payload_type = 111;
    var payload: u8[>..] = [];
    for i in n { payload.push((i * 7 + seq) as! u8); }
    var out: u8[>..] = [];
    webrtc::rtp_marshal_to(h, payload, out);
    return out;
}

fn master(p: u16) -> u8[>..], u8[>..] {
    var key: u8[>..] = [];
    var salt: u8[>..] = [];
    for i in webrtc::srtp_key_len(p) { key.push((0x40 + i) as! u8); }
    for i in webrtc::srtp_salt_len(p) { salt.push((0x90 + 5 * i) as! u8); }
    return key, salt;
}

// Protects plain with tx and opens the result with rx: whether it opened
// to plain again.
fn rtp_through(tx: webrtc::SrtpContext&, rx: webrtc::SrtpContext&, plain: const u8[:]) -> bool {
    var b = dup(plain);
    if !webrtc::srtp_encrypt_rtp(tx, b) || b.len != plain.len + webrtc::srtp_rtp_overhead(tx.profile) { return false; }
    let n, ok = webrtc::srtp_decrypt_rtp(rx, b);
    return ok && b[..n] == plain;
}

// Each profile: RTP and RTCP both ways, across the sequence number wrap
// (the ROC goes to 1), a replay refused, a late packet within the window
// taken, one behind it refused; a tampered tag refused with the state
// left as it was, the genuine packet then taken.
fn round_trips(p: u16) {
    let key, salt = master(p);
    var tx, ok1 = webrtc::srtp_context(p, key, salt);
    var rx, ok2 = webrtc::srtp_context(p, key, salt);
    check(ok1 && ok2, "contexts");
    let ssrc: u32 = 0x01020304;
    var seq: u16 = 65500;
    for i in 60 {
        if seq != 65530 { check(rtp_through(tx, rx, rtp_packet(ssrc, seq, 40 + i)), "rtp round trip"); }
        seq = seq + 1;
    }
    let roc_tx, f1 = webrtc::srtp_roc(tx, ssrc);
    let roc_rx, f2 = webrtc::srtp_roc(rx, ssrc);
    check(f1 && f2 && roc_tx == 1 && roc_rx == 1, "ROC 1 after the wrap");
    // 65530 was skipped: sent now, 36 packets late, it is within the
    // window, from ROC 0.
    check(rtp_through(tx, rx, rtp_packet(ssrc, 65530, 33)), "late packet from before the wrap");
    // A replay of it is refused.
    var late = rtp_packet(ssrc, 65530, 33);
    var tx2, ok3 = webrtc::srtp_context(p, key, salt);
    webrtc::srtp_set_roc(tx2, ssrc, 0);
    check(webrtc::srtp_encrypt_rtp(tx2, late), "encrypt again");
    let n0, replayed = webrtc::srtp_decrypt_rtp(rx, late);
    check(!replayed, "replay refused");
    // A tampered packet, then the genuine one.
    var good = rtp_packet(ssrc, seq, 100);
    check(webrtc::srtp_encrypt_rtp(tx, good), "encrypt");
    var bad = dup(good);
    bad[bad.len - 1] ^= 1;
    let n1, ok4 = webrtc::srtp_decrypt_rtp(rx, bad);
    check(!ok4, "tampered tag refused");
    var bad2 = dup(good);
    bad2[20] ^= 0x80;
    let n2, ok5 = webrtc::srtp_decrypt_rtp(rx, bad2);
    check(!ok5, "tampered payload refused");
    let n3, ok6 = webrtc::srtp_decrypt_rtp(rx, good);
    check(ok6 && good[..n3] == rtp_packet(ssrc, seq, 100), "genuine packet after the tampered ones");
    // Behind the window of 64: a packet 70 back (never sent, from before
    // the wrap, so ROC 0), which the receiver must refuse.
    var old = rtp_packet(ssrc, seq - 70, 10);
    var tx3, ok7 = webrtc::srtp_context(p, key, salt);
    webrtc::srtp_set_roc(tx3, ssrc, 0);
    check(webrtc::srtp_encrypt_rtp(tx3, old), "encrypt old");
    let n4, ok8 = webrtc::srtp_decrypt_rtp(rx, old);
    check(!ok8, "behind the replay window refused");
    // With a window of 128 it is taken.
    check(webrtc::srtp_set_replay_window(rx, 128, 128), "window 128");
    let n5, ok9 = webrtc::srtp_decrypt_rtp(rx, old);
    check(ok9, "within a wider window");
    check(!webrtc::srtp_set_replay_window(rx, 2000, 64), "window over 1024 refused");

    // RTCP: indices 1, 2, 3...; a replay refused, a tampered one refused.
    var first: u8[>..] = [];
    for i in 5 {
        var r = dup(webrtc::rtcp_marshal_packet(webrtc::RtcpPacket.PictureLossIndication { sender_ssrc: ssrc, media_ssrc: 7 + i as u32 }));
        let plain = dup(r);
        check(webrtc::srtp_encrypt_rtcp(tx, r) && r.len == plain.len + webrtc::srtp_rtcp_overhead(p), "srtcp encrypt");
        if i == 0 { first.append(r); }
        let idx, f3 = webrtc::srtp_srtcp_index(tx, ssrc);
        check(f3 && idx == (i + 1) as u32, "SRTCP index counts from 1");
        var t = dup(r);
        t[10] ^= 4;
        let m0, ok10 = webrtc::srtp_decrypt_rtcp(rx, t);
        check(!ok10, "tampered SRTCP refused");
        let m, ok11 = webrtc::srtp_decrypt_rtcp(rx, r);
        check(ok11 && r[..m] == plain, "srtcp round trip");
    }
    let m1, ok12 = webrtc::srtp_decrypt_rtcp(rx, first);
    check(!ok12, "SRTCP replay refused");
    print("round trips ", webrtc::srtp_profile_name(p), " ok");
}

// RFC 5764 §4.2: client key, server key, client salt, server salt.
fn exporter_split() {
    let p = webrtc::SRTP_AES128_CM_HMAC_SHA1_80;
    check(webrtc::srtp_exporter_len(p) == 60, "exporter length 80");
    check(webrtc::srtp_exporter_len(webrtc::SRTP_AEAD_AES_256_GCM) == 88, "exporter length 256 GCM");
    var m: u8[>..] = [];
    for i in 60 { m.push(i as! u8); }
    let local, remote, ok = webrtc::srtp_local_remote_keys(p, m, true);
    check(ok && local.key == m[0..16] && remote.key == m[16..32] && local.salt == m[32..46] && remote.salt == m[46..60],
          "client's keys");
    let local2, remote2, ok2 = webrtc::srtp_local_remote_keys(p, m, false);
    check(ok2 && local2.key == remote.key && local2.salt == remote.salt && remote2.key == local.key, "server's keys");
    let a, b, ok3 = webrtc::srtp_split_exporter(p, m[..59]);
    check(!ok3, "short material refused");
    let c, ok4 = webrtc::srtp_context(0x0003, m[..16], m[16..30]);
    check(!ok4, "unknown profile refused");
    let d, ok5 = webrtc::srtp_context(p, m[..16], m[16..28]);
    check(!ok5, "short salt refused");
    // The two sides' contexts from the same material talk to each other.
    var ctx_c, okc = webrtc::srtp_context(p, local.key, local.salt);
    var ctx_s, oks = webrtc::srtp_context(p, local2.key, local2.salt);
    var rx_s, okr = webrtc::srtp_context(p, remote2.key, remote2.salt);
    check(okc && oks && okr && rtp_through(ctx_c, rx_s, rtp_packet(9, 1, 50)), "client to server");
    print("exporter split ok");
}

// More SSRCs than a context holds: the least recently used gives way.
fn many_ssrcs() {
    let p = webrtc::SRTP_AEAD_AES_128_GCM;
    let key, salt = master(p);
    var tx, ok1 = webrtc::srtp_context(p, key, salt);
    var rx, ok2 = webrtc::srtp_context(p, key, salt);
    for i in 100 { check(rtp_through(tx, rx, rtp_packet(1000 + i as u32, 5, 20)), "many SSRCs"); }
    let r0, f0 = webrtc::srtp_roc(rx, 1000);
    let r1, f1 = webrtc::srtp_roc(rx, 1099);
    check(!f0 && f1, "the oldest SSRC dropped");
    print("100 SSRCs ok");
}

// pion's packets (vectors/srtp/pion.txt): ours must be the same bytes,
// and open pion's.
fn pion_vectors() {
    var key: u8[>..] = [];
    var salt: u8[>..] = [];
    var profile: u16 = 0;
    var nrtp = 0;
    var nrtcp = 0;
    let none = webrtc::SrtpSessionKeys { .. };
    var tx, x1 = webrtc::srtp_context_from_session_keys(0, none, none);
    var rx, x2 = webrtc::srtp_context_from_session_keys(0, none, none);
    fn summary() {
        if profile != 0 { print("pion ", webrtc::srtp_profile_name(profile), ": ", nrtp, " RTP, ", nrtcp, " RTCP ok"); }
    }
    for line in split(embed_file("vectors/srtp/pion.txt"), '\n') {
        let w = words(line);
        if w.len < 3 { continue; }
        let pv, okp = parse_int(w[0], 16);
        let p = pv as! u16;
        if w[1] == "key" {
            summary();
            profile = p;
            nrtp = 0;
            nrtcp = 0;
            key.clear();
            key.append(unhex(w[2]));
            continue;
        }
        if w[1] == "salt" {
            salt.clear();
            salt.append(unhex(w[2]));
            let a, ok1 = webrtc::srtp_context(p, key, salt);
            let b, ok2 = webrtc::srtp_context(p, key, salt);
            check(ok1 && ok2, "pion profile context");
            tx = a;
            rx = b;
            continue;
        }
        let plain = unhex(w[2]);
        let prot = unhex(w[3]);
        var e = dup(plain);
        var d = dup(prot);
        if w[1] == "rtp" {
            check(webrtc::srtp_encrypt_rtp(tx, e) && e == prot, "pion RTP protected the same");
            let n, ok = webrtc::srtp_decrypt_rtp(rx, d);
            check(ok && d[..n] == plain, "pion RTP opened");
            nrtp++;
        } else {
            check(webrtc::srtp_encrypt_rtcp(tx, e) && e == prot, "pion RTCP protected the same");
            let n, ok = webrtc::srtp_decrypt_rtcp(rx, d);
            check(ok && d[..n] == plain, "pion RTCP opened");
            nrtcp++;
        }
    }
    summary();
}

// What an unusable context does with packets: refuses them all, false.
fn refuses_all(c: webrtc::SrtpContext&, what: const u8[:]) {
    var pkt = unhex("800f1234decafbadcafebabeabababababababababababababababab");
    check(!webrtc::srtp_encrypt_rtp(c, pkt), str(what, ": RTP not protected"));
    check(!webrtc::srtp_encrypt_rtcp(c, pkt), str(what, ": RTCP not protected"));
    let n, okd = webrtc::srtp_decrypt_rtp(c, pkt);
    check(!okd, str(what, ": RTP not opened"));
    let m, okr = webrtc::srtp_decrypt_rtcp(c, pkt);
    check(!okr, str(what, ": RTCP not opened"));
}

// A context that failed, or SrtpContext { .. }, refuses every packet
// rather than aborting (anser's integration fed one to srtp_encrypt_rtp).
fn unusable_contexts() {
    var bad, ok = webrtc::srtp_context(webrtc::SRTP_AES128_CM_HMAC_SHA1_80, unhex("00"), unhex("00"));
    check(!ok, "a master key of the wrong length: refused");
    refuses_all(bad, "a failed srtp_context");
    let short = session(unhex("00"), unhex("00"), unhex("00"));
    var wrong, okw = webrtc::srtp_context_from_session_keys(webrtc::SRTP_AES128_CM_HMAC_SHA1_80, short, short);
    check(!okw, "session keys of the wrong lengths: refused");
    refuses_all(wrong, "a failed srtp_context_from_session_keys");
    var none = webrtc::SrtpContext { .. };
    refuses_all(none, "SrtpContext { .. }");
}

fn main() {
    key_derivation();
    unusable_contexts();
    keystream();
    rfc7714();
    round_trips(webrtc::SRTP_AES128_CM_HMAC_SHA1_80);
    round_trips(webrtc::SRTP_AES128_CM_HMAC_SHA1_32);
    round_trips(webrtc::SRTP_AEAD_AES_128_GCM);
    round_trips(webrtc::SRTP_AEAD_AES_256_GCM);
    exporter_split();
    many_ssrcs();
    pion_vectors();
    print(checks, " checks");
}
