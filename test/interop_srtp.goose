// SRTP the other way: webrtc.srtp protects RTP and RTCP packets under each
// of the four profiles, with keys and packets of its own (two streams,
// one across the sequence number wrap, packets of every size up to 1200
// bytes), and writes them to FILE for pion/srtp to open:
//
//   goose test/interop_srtp.goose -- FILE
//   (cd test/interop/srtp && go run . check FILE)
//
// test/srtp.goose checks the direction from pion with committed vectors;
// this one needs Go, so run_tests leaves it out.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v0.9.8";
import webrtc.rtp;
import webrtc.srtp;

fn put_hex(out: u8[>..]&, b: const u8[:]) { for x in b { format_int(out, x, 16, 2, '0'); } }

fn line(out: u8[>..]&, p: u16, kind: const u8[:], plain: const u8[:], prot: const u8[:]) {
    format_int(out, p, 16, 4, '0');
    format(out, " ", kind, " ");
    put_hex(out, plain);
    if prot.len > 0 {
        out.push(' ');
        put_hex(out, prot);
    }
    out.push('\n');
}

fn main() {
    let a = args();
    if a.len < 2 {
        print("usage: interop_srtp FILE");
        exit(2);
    }
    var out: u8[>..] = [];
    let profiles: u16[4] = [webrtc::SRTP_AES128_CM_HMAC_SHA1_80, webrtc::SRTP_AES128_CM_HMAC_SHA1_32,
                            webrtc::SRTP_AEAD_AES_128_GCM, webrtc::SRTP_AEAD_AES_256_GCM];
    var total = 0;
    for p in profiles {
        var key: u8[>..] = [];
        var salt: u8[>..] = [];
        for i in webrtc::srtp_key_len(p) { key.push((0xc0 ^ (i * 37 + p)) as! u8); }
        for i in webrtc::srtp_salt_len(p) { salt.push((i * 11 + 5) as! u8); }
        line(out, p, "key", key, "");
        line(out, p, "salt", salt, "");
        var c, ok = webrtc::srtp_context(p, key, salt);
        assert(ok);
        for i in 300 {
            var h = webrtc::rtp_header();
            h.ssrc = if i % 3 == 0 { 0x5eed0001 } else { 0x0badf00d };
            h.sequence_number = (65400 + i) as! u16;
            h.timestamp = (i * 960) as! u32;
            h.payload_type = 111;
            h.marker = i % 10 == 0;
            if i % 7 == 0 { webrtc::rtp_set_extension(h, 1, [(i % 256) as! u8, 0x55]); }
            var payload: u8[>..] = [];
            for k in (i * 37) % 1200 + 1 { payload.push((k * i + 3) as! u8); }
            var plain: u8[>..] = [];
            assert(webrtc::rtp_marshal_to(h, payload, plain));
            var prot: u8[>..] = [];
            prot.append(plain);
            assert(webrtc::srtp_encrypt_rtp(c, prot));
            line(out, p, "rtp", plain, prot);
            total++;
            if i % 25 == 0 {
                var pkts: webrtc::RtcpPacket..[>..] = [];
                pkts.push(webrtc::RtcpPacket.ReceiverReport { ssrc: 0x0badf00d, reports: [], profile_extensions: "" });
                pkts.push(webrtc::RtcpPacket.SourceDescription { chunks: webrtc::rtcp_cname_chunk(0x0badf00d, "goose") });
                pkts.push(webrtc::RtcpPacket.PictureLossIndication { sender_ssrc: 0x0badf00d, media_ssrc: 0x5eed0001 });
                let r, okr = webrtc::rtcp_marshal(pkts);
                var rp: u8[>..] = [];
                rp.append(r);
                assert(webrtc::srtp_encrypt_rtcp(c, rp));
                line(out, p, "rtcp", r, rp);
                total++;
            }
        }
    }
    if !write_file(a[1], out) {
        print("cannot write ", a[1]);
        exit(1);
    }
    print(total, " packets written to ", a[1]);
}
