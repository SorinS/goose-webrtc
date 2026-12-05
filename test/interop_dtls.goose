// webrtc.dtls against pion/dtls (test/interop/dtls/main.go), over UDP on
// 127.0.0.1: either side, a suite, a group and the SRTP profiles offered
// chosen by the arguments; certificates both ways, each checked against
// the fingerprint the other wrote to a file (the client's in the
// handshake, through remote_fingerprint; the server's after it, as a
// WebRTC stack can); then the SRTP keying material printed, for run.py
// to compare with pion's, and a few messages echoed.
//
//   goose test/interop_dtls.goose -- client|server PORT aes128|aes256|chacha x25519|p256|p384 \
//       all|gcm128|gcm256|sha1_80|sha1_32 FP_OUT PEER_FP [MTU]

import std;
import os;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v0.9.8";
import net from "SorinS/goose-net@v0.9.8";
import webrtc.dtls;
import webrtc.dtls_udp;

fn fail(why: const u8[:]) {
    print("FAIL ", why);
    exit(1);
}

fn hex(b: const u8[:]) -> u8[>..] {
    let digits = "0123456789abcdef";
    var out: u8[>..] = [];
    for x in b { out.push(digits[x >> 4]); out.push(digits[x & 15]); }
    return out;
}

fn read_fingerprint(path: const u8[:]) -> u8[>..] {
    var t: u8[>..] = [];
    for i in 200 {
        if file_exists(path) && read_file(path, t) { break; }
        sleep_ms(50);
    }
    while t.len > 0 && (t[t.len - 1] == '\n' || t[t.len - 1] == '\r') { t.pop(); }
    return t;
}

fn main() {
    let a = args();
    if a.len < 8 { fail("usage: client|server PORT SUITE GROUP SRTP FP_OUT PEER_FP [MTU]"); }
    let server = a[1] == "server";
    let port, okp = parse_int(a[2], 10);
    var cfg = webrtc::dtls_config(webrtc::dtls_generate_certificate());
    cfg.suites.clear();
    cfg.suites.push(if a[3] == "aes256" { 0xc02c } else if a[3] == "chacha" { 0xcca9 } else { 0xc02b });
    cfg.groups.clear();
    cfg.groups.push(if a[4] == "p256" { webrtc::DTLS_GROUP_P256 } else if a[4] == "p384" { webrtc::DTLS_GROUP_P384 }
                    else { webrtc::DTLS_GROUP_X25519 });
    if a[5] != "all" {
        cfg.srtp_profiles.clear();
        cfg.srtp_profiles.push(if a[5] == "gcm128" { webrtc::DTLS_SRTP_AEAD_AES_128_GCM }
                               else if a[5] == "gcm256" { webrtc::DTLS_SRTP_AEAD_AES_256_GCM }
                               else if a[5] == "sha1_32" { webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_32 }
                               else { webrtc::DTLS_SRTP_AES128_CM_HMAC_SHA1_80 });
    }
    if a.len > 8 { let mtu, okm = parse_int(a[8], 10); cfg.mtu = mtu; }
    var fp = webrtc::dtls_fingerprint(cfg.certificate.der);
    fp.push('\n');
    if !write_file(a[6], fp) { fail("cannot write the fingerprint"); }

    var c: webrtc::DtlsConn;
    var fd: i64 = -1;
    var peer = net::AddrPort { addr: net::Addr { .. }, port: 0 };
    if server {
        fd = net::listen_udp("127.0.0.1", port);
        if fd < 0 { fail("listen"); }
        print("listening");
        flush_stdout();
        var s, from, e = webrtc::dtls_accept(fd, cfg, 20000);
        if e != 0 { let al, recvd = webrtc::dtls_alert(s); fail(str("accept ", e, " alert ", al, " received ", recvd)); }
        // The client's certificate against its fingerprint, now that it is here.
        if !webrtc::dtls_fingerprint_matches(webrtc::dtls_peer_certificate(s), read_fingerprint(a[7])) {
            fail("the client's fingerprint");
        }
        print("peer fingerprint ok");
        c = s;
        peer = from;
    } else {
        cfg.remote_fingerprint.append(read_fingerprint(a[7]));
        var cl, sock, e = webrtc::dtls_dial("127.0.0.1", port, cfg, 20000);
        if e != 0 { let al, recvd = webrtc::dtls_alert(cl); fail(str("dial ", e, " alert ", al, " received ", recvd)); }
        print("peer fingerprint ok");
        c = cl;
        fd = sock;
    }
    let st = webrtc::dtls_connection_state(c);
    let keys, okk = webrtc::dtls_srtp_keys(c);
    if !okk { fail("no SRTP keys"); }
    var km: u8[>..] = [];
    km.append(keys.client_key);
    km.append(keys.server_key);
    km.append(keys.client_salt);
    km.append(keys.server_salt);
    print("suite 0x", hex([(st.suite >> 8) as! u8, st.suite as! u8]), " profile 0x",
          hex([(st.srtp_profile >> 8) as! u8, st.srtp_profile as! u8]));
    print("srtp ", hex(km));

    fn step() -> i64 {
        if server { return webrtc::dtls_step_to(fd, c, peer, 100); }
        return webrtc::dtls_step(fd, c, 100);
    }
    let msgs = 3;
    var got = 0;
    if !server {
        for i in msgs {
            if !webrtc::dtls_send(c, str("ping ", i)) { fail("send"); }
            var answered = false;
            for k in 100 {
                if step() != 0 { fail("closed"); }
                let d, ok = webrtc::dtls_read(c);
                if ok { print("got \"", d, "\""); answered = true; break; }
            }
            if !answered { fail("no echo"); }
        }
        webrtc::dtls_close(c);
        let r = step();
    } else {
        for k in 300 {
            if step() != 0 { break; }
            let d, ok = webrtc::dtls_read(c);
            if ok {
                print("got \"", d, "\"");
                var e: u8[>..] = [];
                e.append("echo ");
                e.append(d);
                if !webrtc::dtls_send(c, e) { fail("send"); }
                got++;
            }
        }
        if got != msgs { fail("not every message came"); }
        if !webrtc::dtls_closed(c) { fail("no close_notify"); }
    }
    print("done");
}
