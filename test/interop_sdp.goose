// The Goose side of test/interop/sdp, which runs it:
//
//   goose interop_sdp.goose -- offer              an offer: a data channel, audio and video
//   goose interop_sdp.goose -- answer FILE        an answer to the offer in FILE
//   goose interop_sdp.goose -- parse FILE         FILE parsed and written back unchanged,
//                                                 and a summary of each section
//
// Descriptions go to standard output; a failure exits 1.

import std;
import os;
import webrtc from "..";
import webrtc.sdp;

fn fail(what: const u8[:]) {
    write_stderr(str("interop_sdp: ", what, "\n"));
    exit(1);
}

fn transport() -> webrtc::SdpTransport {
    var t = webrtc::SdpTransport { .. };
    t.ice_ufrag.append("gooseUfrag01");
    t.ice_pwd.append("goosePasswordGoosePassword");
    let f, ok = webrtc::sdp_parse_fingerprint(
        "sha-256 6B:8B:F0:65:5F:78:E2:51:3B:AC:6F:F3:3F:46:1B:35:DC:B8:5F:64:1A:24:C2:43:F0:A1:58:D0:A1:2C:19:08");
    t.fingerprints.push(f);
    t.end_of_candidates = true;
    return t;
}

fn candidates() -> webrtc::SdpCandidate[>..] {
    var cs: webrtc::SdpCandidate[>..] = [];
    let c, ok = webrtc::sdp_parse_candidate("candidate:1 1 udp 2130706431 192.0.2.10 50000 typ host generation 0");
    cs.push(c);
    return cs;
}

fn sections() -> webrtc::SdpSection[>..] {
    var ss: webrtc::SdpSection[>..] = [];
    ss.push(webrtc::sdp_new_section("application", "0"));
    var a = webrtc::sdp_new_section("audio", "1");
    a.codecs.push(webrtc::sdp_codec(111, "opus", 48000, 2, "minptime=10;useinbandfec=1"));
    webrtc::sdp_codec_add_feedback(a.codecs[0], "transport-cc");
    a.codecs.push(webrtc::sdp_codec(0, "PCMU", 8000, 0, ""));
    a.extmaps.push(webrtc::sdp_extmap(1, "urn:ietf:params:rtp-hdrext:sdes:mid"));
    a.stream_id.append("goose-stream");
    a.track_id.append("goose-audio");
    a.ssrc = 1111;
    a.cname.append("goose-cname");
    ss.push(a);
    var v = webrtc::sdp_new_section("video", "2");
    var vp8 = webrtc::sdp_codec(96, "VP8", 90000, 0, "");
    for fb in ["goog-remb", "transport-cc", "ccm fir", "nack", "nack pli"] { webrtc::sdp_codec_add_feedback(vp8, fb); }
    v.codecs.push(vp8);
    v.codecs.push(webrtc::sdp_codec(97, "rtx", 90000, 0, "apt=96"));
    var h264 = webrtc::sdp_codec(102, "H264", 90000, 0, "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f");
    for fb in ["goog-remb", "transport-cc", "ccm fir", "nack", "nack pli"] { webrtc::sdp_codec_add_feedback(h264, fb); }
    v.codecs.push(h264);
    v.extmaps.push(webrtc::sdp_extmap(1, "urn:ietf:params:rtp-hdrext:sdes:mid"));
    v.direction = webrtc::SDP_RECVONLY;
    ss.push(v);
    return ss;
}

fn summary(d: const webrtc::Sdp&) {
    for k in webrtc::sdp_media_count(d) {
        let fps, fok = webrtc::sdp_fingerprints(d, k);
        let cs, cok = webrtc::sdp_candidates(d, k);
        var line = str(webrtc::sdp_media_kind(d, k), " port ", webrtc::sdp_media_port(d, k), " mid ", webrtc::sdp_mid(d, k),
                       " ", webrtc::sdp_direction_text(webrtc::sdp_direction(d, k)),
                       " setup ", webrtc::sdp_setup_text(webrtc::sdp_setup(d, k)),
                       " ufrag ", webrtc::sdp_ice_ufrag(d, k), " fingerprints ", fps.len, " candidates ", cs.len);
        if !fok || !cok { fail("a malformed fingerprint or candidate"); }
        for c in webrtc::sdp_codecs(d, k) { format(line, " ", c.name, "/", c.clock_rate, ":", c.payload_type); }
        if webrtc::sdp_media_kind(d, k) == "application" { format(line, " sctp-port ", webrtc::sdp_sctp_port(d, k)); }
        write_stderr(str(line, "\n"));
    }
}

fn load(path: const u8[:]) -> webrtc::Sdp {
    var text: u8[>..] = [];
    if !read_file(path, text) { fail(str("cannot read ", path)); }
    let d, e, line = webrtc::sdp_parse(text);
    if e != webrtc::SDP_OK { fail(str(path, ": line ", line, ": ", webrtc::sdp_error_text(e))); }
    // What came in goes out unchanged, once the line ends are "\r\n".
    var crlf: u8[>..] = [];
    each_split(text, '\n') {
        var l = it;
        if l.len > 0 && l[l.len - 1] == '\r' { l = l[..l.len - 1]; }
        if l.len > 0 { crlf.append(l); crlf.append("\r\n"); }
    };
    if webrtc::sdp_string(d) != crlf { fail(str(path, ": not written back as it came")); }
    return d;
}

fn main() {
    let a = args();
    if a.len < 2 { fail("usage: offer | answer FILE | parse FILE"); }
    let ss = sections();
    let cs = candidates();
    let t = transport();
    if a[1] == "offer" {
        let d, e = webrtc::sdp_create_offer(4611731400430051336, 1, t, ss, cs);
        if e != webrtc::SDP_OK { fail(webrtc::sdp_error_text(e)); }
        write_stdout(webrtc::sdp_string(d));
    } else if a[1] == "answer" && a.len > 2 {
        let offer = load(a[2]);
        var tt = t;
        tt.setup = webrtc::SDP_SETUP_ACTIVE;
        var local = sections();
        // As answerer, send and receive video too.
        local[2].direction = webrtc::SDP_SENDRECV;
        local[2].stream_id.append("goose-stream");
        local[2].track_id.append("goose-video");
        local[2].ssrc = 2222;
        local[2].rtx_ssrc = 2223;
        local[2].cname.append("goose-cname");
        let d, e = webrtc::sdp_create_answer(offer, 1234567890, 1, tt, local, cs);
        if e != webrtc::SDP_OK { fail(webrtc::sdp_error_text(e)); }
        summary(d);
        write_stdout(webrtc::sdp_string(d));
    } else if a[1] == "parse" && a.len > 2 {
        let d = load(a[2]);
        summary(d);
    } else {
        fail("usage: offer | answer FILE | parse FILE");
    }
}
