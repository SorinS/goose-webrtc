// SDP (RFC 8866) and JSEP's offer/answer (RFC 9429): pion's offers and
// answer parsed and written back unchanged, with their typed attributes
// read; what the parser refuses and on which line; candidates,
// fingerprints, extmaps, ssrcs and codecs read and written; the builders
// keeping RFC 8866's order; an offer and the answers to it: codecs
// intersected, directions and DTLS roles answered, sections rejected,
// the BUNDLE group kept to what was accepted.

import std;
import webrtc from "..";
import webrtc.sdp;

var checks = 0;

fn check(ok: bool, what: const u8[:]) {
    checks++;
    if !ok {
        print("FAIL ", what);
        exit(1);
    }
}

// text with "\r\n" between lines.
fn crlf(text: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    each_split(text, '\n') {
        var l = it;
        if l.len > 0 && l[l.len - 1] == '\r' { l = l[..l.len - 1]; }
        if l.len > 0 { out.append(l); out.append("\r\n"); }
    };
    return out;
}

fn parsed(text: const u8[:], what: const u8[:]) -> webrtc::Sdp {
    let d, e, line = webrtc::sdp_parse(text);
    if e != webrtc::SDP_OK { print(what, ": line ", line, ": ", webrtc::sdp_error_text(e)); }
    check(e == webrtc::SDP_OK && line == 0, what);
    return d;
}

fn refused(text: const u8[:], err: i64, at: i64, what: const u8[:]) {
    let d, e, line = webrtc::sdp_parse(text);
    if e != err || line != at { print(what, ": got error ", e, " on line ", line); }
    check(e == err && line == at, what);
}

// --- pion's descriptions ------------------------------------------------------------------

fn pion_offer() {
    let text = embed_file("vectors/sdp/pion_offer.sdp");
    let d = parsed(text, "pion's offer parses");
    check(webrtc::sdp_string(d) == text, "pion's offer is written back unchanged");
    check(webrtc::sdp_media_count(d) == 3, "three sections");
    let o = webrtc::sdp_origin(d);
    check(o.username == "-" && o.session_id == 2338788676887674242 && o.session_version == 1796504579 &&
          o.nettype == "IN" && o.addrtype == "IP4" && o.address == "0.0.0.0", "the origin");
    check(webrtc::sdp_session_name(d) == "-", "the session name");
    let mids, has = webrtc::sdp_bundle_group(d);
    check(has && mids.len == 3 && mids[0] == "0" && mids[1] == "1" && mids[2] == "2", "BUNDLE 0 1 2");
    check(webrtc::sdp_media_kind(d, 0) == "audio" && webrtc::sdp_media_kind(d, 1) == "video" &&
          webrtc::sdp_media_kind(d, 2) == "application", "the kinds");
    check(webrtc::sdp_media_port(d, 0) == 9 && webrtc::sdp_media_proto(d, 0) == "UDP/TLS/RTP/SAVPF" &&
          webrtc::sdp_media_formats(d, 0) == "111 9 0 8", "the audio m= line");
    check(webrtc::sdp_media_proto(d, 2) == "UDP/DTLS/SCTP" && webrtc::sdp_media_formats(d, 2) == "webrtc-datachannel",
          "the data channel m= line");
    check(webrtc::sdp_media_by_mid(d, "1") == 1 && webrtc::sdp_media_by_mid(d, "7") == -1, "sections by mid");
    let addr, aok = webrtc::sdp_connection_address(d, 1);
    check(aok && addr == "0.0.0.0", "c= of a section");
    for k in 3 {
        check(webrtc::sdp_ice_ufrag(d, k) == "eIZoOXfDVshKKyld" && webrtc::sdp_ice_pwd(d, k) == "DxnQpZVFzuCNFXwJIFROMXilgVMuMDNK",
              "ICE credentials in each section");
        check(webrtc::sdp_setup(d, k) == webrtc::SDP_SETUP_ACTPASS, "setup:actpass");
        check(webrtc::sdp_direction(d, k) == webrtc::SDP_SENDRECV, "sendrecv");
        // The fingerprint is the session's.
        let fs, fok = webrtc::sdp_fingerprints(d, k);
        check(fok && fs.len == 1 && fs[0].algorithm == "sha-256" && fs[0].digest.len == 32 && fs[0].digest[0] == 0x09 &&
              fs[0].digest[31] == 0xC5, "the session's fingerprint");
    }
    check(!webrtc::sdp_ice_trickle(d, 0) && !webrtc::sdp_ice_lite(d), "no trickle option, not lite");
    check(webrtc::sdp_rtcp_mux(d, 0) && webrtc::sdp_rtcp_rsize(d, 1) && !webrtc::sdp_rtcp_mux(d, 2), "rtcp-mux, rtcp-rsize");
    check(webrtc::sdp_has_attribute(d, -1, "extmap-allow-mixed") && webrtc::sdp_has_attribute(d, -1, "cryptex"),
          "session flags");
    let ms, msok = webrtc::sdp_attribute(d, -1, "msid-semantic");
    check(msok && ms == "WMS *", "msid-semantic's value");

    // Audio: opus and three static types with rtpmaps.
    let ac = webrtc::sdp_codecs(d, 0);
    check(ac.len == 4 && ac[0].payload_type == 111 && ac[0].name == "opus" && ac[0].clock_rate == 48000 &&
          ac[0].channels == 2 && ac[0].fmtp == "minptime=10;useinbandfec=1" && ac[0].rtcp_fb.len == 1 &&
          ac[0].rtcp_fb[0] == "transport-cc", "opus");
    check(ac[1].name == "G722" && ac[2].name == "PCMU" && ac[3].name == "PCMA" && ac[3].payload_type == 8, "G722, PCMU, PCMA");
    let opus = webrtc::sdp_codec(0, "OPUS", 48000, 2, "");
    let pt, ptok = webrtc::sdp_payload_type_for_codec(d, 0, opus);
    check(ptok && pt == 111, "opus's payload type, the name without case");

    // Video: VP8, H264 in four profiles and two packetization modes,
    // H265, AV1, VP9 in two profiles, each with its rtx.
    let vc = webrtc::sdp_codecs(d, 1);
    check(vc.len == 24, "24 video payload types");
    check(vc[0].name == "VP8" && vc[0].rtcp_fb.len == 5 && vc[0].rtcp_fb[1] == "ccm fir", "VP8 and its feedback");
    check(vc[1].name == "rtx" && vc[1].fmtp == "apt=96", "VP8's rtx");
    let h, hok = webrtc::sdp_codec_for_payload_type(d, 1, 108);
    check(hok && h.name == "H264" && webrtc::sdp_fmtp_param_or(h.fmtp, "packetization-mode", "") == "0" &&
          webrtc::sdp_fmtp_param_or(h.fmtp, "profile-level-id", "") == "42e01f", "H264 on 108");
    let none, nok = webrtc::sdp_codec_for_payload_type(d, 1, 50);
    check(!nok, "no payload type 50");
    let ex, eok = webrtc::sdp_extmaps(d, 1);
    check(eok && ex.len == 4 && ex[0].id == 1 && ex[0].uri == "urn:ietf:params:rtp-hdrext:sdes:mid" && ex[0].direction == 0 &&
          ex[3].id == 4, "the video extmaps");
    let gs, gok = webrtc::sdp_ssrc_groups(d, 1);
    check(gok && gs.len == 1 && gs[0].semantics == "FID" && gs[0].ssrcs.len == 2 && gs[0].ssrcs[0] == 3504627339 &&
          gs[0].ssrcs[1] == 2686694097, "ssrc-group:FID");
    let ss, sok = webrtc::sdp_ssrcs(d, 1);
    check(sok && ss.len == 8 && ss[0].ssrc == 3504627339 && ss[0].attribute == "cname" && ss[0].value == "pion-stream" &&
          ss[1].attribute == "msid" && ss[1].value == "pion-stream pion-video", "the ssrc lines");
    let ids = webrtc::sdp_ssrc_ids(d, 1);
    check(ids.len == 2 && ids[1] == 2686694097, "two SSRCs");
    let stream, track, mok = webrtc::sdp_msid(d, 0);
    check(mok && stream == "pion-stream" && track == "pion-audio", "msid");

    // Candidates are in the first section only (BUNDLE).
    let cs, cok = webrtc::sdp_candidates(d, 0);
    check(cok && cs.len == 6, "six candidates");
    check(cs[0].foundation == "1020016950" && cs[0].component == 1 && cs[0].transport == "udp" &&
          cs[0].priority == 2130648831 && cs[0].address == "192.0.2.1" && cs[0].port == 62102 && cs[0].typ == "host" &&
          cs[0].ufrag == "eIZoOXfDVshKKyld" && cs[0].generation == 0 && cs[0].related_port == -1, "the first candidate");
    check(cs[1].component == 2, "an RTCP candidate");
    check(webrtc::sdp_end_of_candidates(d, 0) && !webrtc::sdp_end_of_candidates(d, 1), "end-of-candidates");
    let none2, cok2 = webrtc::sdp_candidates(d, 1);
    check(cok2 && none2.len == 0, "no candidates in the video section");

    check(webrtc::sdp_sctp_port(d, 2) == 5000 && webrtc::sdp_max_message_size(d, 2) == 1073741823, "sctp-port, max-message-size");
    check(webrtc::sdp_sctp_port(d, 0) == -1, "no sctp-port in audio");
}

// Trickled candidates added to a parsed description land in their
// section; the other lines stay as they were.
fn trickle() {
    let text = embed_file("vectors/sdp/pion_offer.sdp");
    var d = parsed(text, "pion's offer");
    let c, ok = webrtc::sdp_parse_candidate("candidate:9 1 udp 1694498815 198.51.100.1 40000 typ srflx raddr 0.0.0.0 rport 0");
    webrtc::sdp_add_candidate(d, 1, c);
    webrtc::sdp_add_flag(d, 1, "end-of-candidates");
    let back = parsed(webrtc::sdp_string(d), "with a trickled candidate");
    let cs, cok = webrtc::sdp_candidates(back, 1);
    check(ok && cok && cs.len == 1 && cs[0].typ == "srflx" && cs[0].port == 40000 && webrtc::sdp_end_of_candidates(back, 1),
          "the candidate in section 1");
    let c0, c0ok = webrtc::sdp_candidates(back, 0);
    check(c0.len == 6, "section 0's unchanged");
    // Everything else is as it was: the new lines are the video section's last two.
    var lines = 0;
    var kept: u8[>..] = [];
    for i in webrtc::sdp_line_count(back) {
        let t = webrtc::sdp_line_text(back, i);
        if webrtc::sdp_line_media(back, i) == 1 && starts_with(t, "candidate:9 ") {
            check(webrtc::sdp_line_text(back, i + 1) == "end-of-candidates" && webrtc::sdp_line_media(back, i + 2) == 2,
                  "after the video section's other lines");
            continue;
        }
        if webrtc::sdp_line_media(back, i) == 1 && t == "end-of-candidates" { continue; }
        kept.push(webrtc::sdp_line_type(back, i));
        kept.push('=');
        kept.append(t);
        kept.append("\r\n");
        lines++;
    }
    check(kept == text && lines == webrtc::sdp_line_count(back) - 2, "the other lines unchanged");
}

fn pion_answer() {
    let text = embed_file("vectors/sdp/pion_answer.sdp");
    let d = parsed(text, "pion's answer parses");
    check(webrtc::sdp_string(d) == text, "pion's answer is written back unchanged");
    check(webrtc::sdp_media_count(d) == 3, "three sections answered");
    for k in 3 {
        check(webrtc::sdp_media_port(d, k) == 9, "each accepted");
        check(webrtc::sdp_setup(d, k) == webrtc::SDP_SETUP_ACTIVE, "setup:active");
    }
    let mids, has = webrtc::sdp_bundle_group(d);
    check(has && mids.len == 3, "BUNDLE kept");
    let ac = webrtc::sdp_codecs(d, 0);
    check(ac.len >= 1 && ac[0].name == "opus" && ac[0].payload_type == 111, "opus answered");
}

fn pion_datachannel() {
    let text = embed_file("vectors/sdp/pion_datachannel_offer.sdp");
    let d = parsed(text, "pion's data channel offer parses");
    check(webrtc::sdp_string(d) == text, "written back unchanged");
    check(webrtc::sdp_media_count(d) == 1 && webrtc::sdp_media_kind(d, 0) == "application" && webrtc::sdp_mid(d, 0) == "0" &&
          webrtc::sdp_sctp_port(d, 0) == 5000, "one data channel section");
    let cs, cok = webrtc::sdp_candidates(d, 0);
    check(cok && cs.len > 0, "with candidates");
}

// A browser's offer, as Chrome writes one: "\n" line ends here, a
// session-level direction, an older a=sctpmap, unknown attributes.
let BROWSER = """
    v=0
    o=- 4611731400430051336 2 IN IP4 127.0.0.1
    s=-
    t=0 0
    a=group:BUNDLE 0 1
    a=extmap-allow-mixed
    a=msid-semantic: WMS stream
    a=recvonly
    m=audio 50000 UDP/TLS/RTP/SAVPF 111 63 9 0 8 13 110 126
    c=IN IP4 198.51.100.7
    b=AS:64
    a=rtcp:9 IN IP4 0.0.0.0
    a=candidate:842163049 1 udp 1677729535 198.51.100.7 50000 typ srflx raddr 10.0.0.5 rport 50000 generation 0 network-id 1 network-cost 10
    a=candidate:3 1 tcp 1518280447 a8b1c2d3-1111-2222-3333-444455556666.local 9 typ host tcptype active generation 0 network-id 1
    a=ice-ufrag:Xq3a
    a=ice-pwd:qwertyuiopasdfghjklzxcvb
    a=ice-options:trickle renomination
    a=fingerprint:sha-256 6B:8B:F0:65:5F:78:E2:51:3B:AC:6F:F3:3F:46:1B:35:DC:B8:5F:64:1A:24:C2:43:F0:A1:58:D0:A1:2C:19:08
    a=setup:actpass
    a=mid:0
    a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level
    a=extmap:2/sendonly http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time
    a=sendonly
    a=msid:stream track
    a=rtcp-mux
    a=rtpmap:111 opus/48000/2
    a=rtcp-fb:111 transport-cc
    a=fmtp:111 minptime=10;useinbandfec=1
    a=rtpmap:63 red/48000/2
    a=fmtp:63 111/111
    a=rtpmap:9 G722/8000
    a=rtpmap:110 telephone-event/48000
    a=rtpmap:126 telephone-event/8000
    a=ssrc:1001 cname:Xf+2
    a=x-google-flag:conference
    m=application 50000 UDP/DTLS/SCTP webrtc-datachannel
    c=IN IP4 198.51.100.7
    a=ice-ufrag:Xq3a
    a=ice-pwd:qwertyuiopasdfghjklzxcvb
    a=fingerprint:SHA-256 6b:8b:f0:65:5f:78:e2:51:3b:ac:6f:f3:3f:46:1b:35:dc:b8:5f:64:1a:24:c2:43:f0:a1:58:d0:a1:2c:19:08
    a=setup:actpass
    a=mid:1
    a=sctp-port:5000
    m=video 0 UDP/TLS/RTP/SAVPF 96
    c=IN IP4 0.0.0.0
    a=mid:2
    a=inactive
    """;

fn browser() {
    let d = parsed(BROWSER, "a browser's offer, with \\n line ends");
    check(webrtc::sdp_string(d) == crlf(BROWSER), "written back with \\r\\n, otherwise unchanged");
    let ms, msok = webrtc::sdp_attribute(d, -1, "msid-semantic");
    check(msok && ms == " WMS stream", "an attribute's value as written");
    let flag, fok = webrtc::sdp_attribute(d, 0, "x-google-flag");
    check(fok && flag == "conference", "an unknown attribute kept");
    check(webrtc::sdp_ice_trickle(d, 0) && webrtc::sdp_ice_option(d, 0, "renomination") && !webrtc::sdp_ice_trickle(d, 1),
          "ice-options");
    check(webrtc::sdp_direction(d, 0) == webrtc::SDP_SENDONLY, "a section's own direction");
    check(webrtc::sdp_direction(d, 1) == webrtc::SDP_RECVONLY, "the session's direction when a section has none");
    check(webrtc::sdp_direction(d, 2) == webrtc::SDP_INACTIVE, "inactive");
    check(webrtc::sdp_media_port(d, 2) == 0, "a section the offerer rejected");
    let addr, aok = webrtc::sdp_connection_address(d, 0);
    check(aok && addr == "198.51.100.7", "the section's c=");
    let cs, cok = webrtc::sdp_candidates(d, 0);
    check(cok && cs.len == 2, "two candidates");
    check(cs[0].typ == "srflx" && cs[0].related_address == "10.0.0.5" && cs[0].related_port == 50000 && cs[0].generation == 0 &&
          cs[0].extensions == "network-id 1 network-cost 10", "a server-reflexive candidate");
    check(cs[1].transport == "tcp" && cs[1].tcptype == "active" && cs[1].address == "a8b1c2d3-1111-2222-3333-444455556666.local" &&
          cs[1].port == 9, "a TCP candidate with an mDNS name");
    // The same fingerprint in either case.
    let f0, ok0 = webrtc::sdp_fingerprints(d, 0);
    let f1, ok1 = webrtc::sdp_fingerprints(d, 1);
    check(ok0 && ok1 && f1[0].algorithm == "sha-256" && f0[0].digest == f1[0].digest, "fingerprints without case");
    let ex, eok = webrtc::sdp_extmaps(d, 0);
    check(eok && ex.len == 2 && ex[1].id == 2 && ex[1].direction == webrtc::SDP_SENDONLY, "an extmap's direction");
    let cc = webrtc::sdp_codecs(d, 0);
    check(cc.len == 8, "eight audio payload types");
    check(cc[1].name == "red" && cc[1].fmtp == "111/111", "red");
    check(cc[4].name == "PCMA" && cc[4].clock_rate == 8000 && cc[5].name == "CN" && cc[3].name == "PCMU",
          "static payload types without an rtpmap");
    check(cc[7].name == "telephone-event" && cc[7].clock_rate == 8000, "telephone-event");
    var bw = 0;
    webrtc::each_sdp_line(d, 0, 'b') { check(webrtc::sdp_line_text(d, it) == "AS:64", "b=AS:64"); bw++; };
    check(bw == 1, "one b= line");
}

fn legacy_sctp() {
    let d = parsed("""
        v=0
        o=- 1 1 IN IP4 0.0.0.0
        s=-
        t=0 0
        m=application 9 DTLS/SCTP 5000
        c=IN IP4 0.0.0.0
        a=sctpmap:5000 webrtc-datachannel 1024
        """, "an older data channel section");
    check(webrtc::sdp_sctp_port(d, 0) == 5000 && webrtc::sdp_max_message_size(d, 0) == 65536, "sctpmap's port, the default size");
}

// --- What the parser refuses ----------------------------------------------------------------

let HEAD = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n";

fn refusals() {
    refused("", webrtc::SDP_ERR_MISSING, 0, "nothing");
    refused("v=0\r\n", webrtc::SDP_ERR_MISSING, 1, "only v=");
    refused("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\n", webrtc::SDP_ERR_MISSING, 3, "no t=");
    refused("o=- 1 1 IN IP4 0.0.0.0\r\n", webrtc::SDP_ERR_MISSING, 1, "o= first");
    refused("v=1\r\n", webrtc::SDP_ERR_VERSION, 1, "v=1");
    refused("v=0\r\ns=-\r\n", webrtc::SDP_ERR_MISSING, 2, "s= before o=");
    refused("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\nt=0 0\r\n", webrtc::SDP_ERR_MISSING, 3, "no s=");
    refused("v=0\r\nv=0\r\n", webrtc::SDP_ERR_ORDER, 2, "v= twice");
    refused("v=0\r\no=- x 1 IN IP4 0.0.0.0\r\n", webrtc::SDP_ERR_ORIGIN, 2, "a session id that is not a number");
    refused("v=0\r\no=- 1 1 IN IP4\r\n", webrtc::SDP_ERR_ORIGIN, 2, "o= with five fields");
    refused("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0\r\n", webrtc::SDP_ERR_TIMING, 4, "t= with one time");
    refused(str(HEAD, "a=x\r\nc=IN IP4 0.0.0.0\r\n"), webrtc::SDP_ERR_ORDER, 6, "c= after a=");
    refused(str(HEAD, "c=IN IP4\r\n"), webrtc::SDP_ERR_ORDER, 5, "c= after t=");
    refused("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4\r\nt=0 0\r\n", webrtc::SDP_ERR_CONNECTION, 4, "c= with two fields");
    refused("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nb=AS\r\nt=0 0\r\n", webrtc::SDP_ERR_BANDWIDTH, 4, "b= without a value");
    refused("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nr=1 2 3\r\nt=0 0\r\n", webrtc::SDP_ERR_ORDER, 4, "r= before t=");
    refused(str(HEAD, "x=1\r\n"), webrtc::SDP_ERR_TYPE, 5, "an unknown type letter");
    refused(str(HEAD, "a=foo\r\nbad line\r\n"), webrtc::SDP_ERR_SYNTAX, 6, "a line without =");
    refused(str(HEAD, "A=foo\r\n"), webrtc::SDP_ERR_SYNTAX, 5, "an upper-case type");
    refused(str(HEAD, "a =foo\r\n"), webrtc::SDP_ERR_SYNTAX, 5, "a space before =");
    refused(str(HEAD, "a=foo\rbar\r\n"), webrtc::SDP_ERR_SYNTAX, 5, "a bare CR");
    refused(str(HEAD, "a=foo\r\n\r\na=bar\r\n"), webrtc::SDP_ERR_SYNTAX, 6, "a blank line in the middle");
    refused(str(HEAD, "a=\r\n"), webrtc::SDP_ERR_ATTRIBUTE, 5, "an empty attribute");
    refused(str(HEAD, "a=:x\r\n"), webrtc::SDP_ERR_ATTRIBUTE, 5, "an attribute without a name");
    refused(str(HEAD, "a=a b:c\r\n"), webrtc::SDP_ERR_ATTRIBUTE, 5, "a name with a space");
    refused(str(HEAD, "m=audio 9 RTP/AVP\r\n"), webrtc::SDP_ERR_MEDIA, 5, "m= without a format");
    refused(str(HEAD, "m=audio 70000 RTP/AVP 0\r\n"), webrtc::SDP_ERR_MEDIA, 5, "a port past 65535");
    refused(str(HEAD, "m=audio x RTP/AVP 0\r\n"), webrtc::SDP_ERR_MEDIA, 5, "a port that is not a number");
    refused(str(HEAD, "m=audio 9 RTP/AVP 0\r\ns=-\r\n"), webrtc::SDP_ERR_ORDER, 6, "s= in a section");
    refused(str(HEAD, "m=audio 9 RTP/AVP 0\r\na=x\r\nc=IN IP4 0.0.0.0\r\n"), webrtc::SDP_ERR_ORDER, 7, "c= after a= in a section");
    refused(str(HEAD, "m=audio 9 RTP/AVP 0\r\ni=a\r\ni=b\r\n"), webrtc::SDP_ERR_ORDER, 7, "i= twice in a section");
    refused("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nm=audio 9 RTP/AVP 0\r\n", webrtc::SDP_ERR_MISSING, 4, "m= before t=");

    // What it takes.
    let ok1 = parsed(str(HEAD, "a=foo"), "no line end at the end");
    check(webrtc::sdp_line_count(ok1) == 5, "five lines");
    let ok2 = parsed(str(HEAD, "a=foo\r\n\r\n\n"), "blank lines at the end");
    check(webrtc::sdp_line_count(ok2) == 5, "the blank lines are not lines");
    let ok3 = parsed("v=0\no=- 1 1 IN IP4 0.0.0.0\ns=\ni=x\nu=http://a\ne=a@b\np=+1\nc=IN IP4 0.0.0.0\nb=CT:1\nt=1 2\nr=1 2 3\nt=3 4\nz=1 2\nk=prompt\na=x\nm=audio 9/2 RTP/AVP 0\ni=y\nc=IN IP4 0.0.0.0\nc=IN IP4 0.0.0.1\nb=AS:1\nk=prompt\na=y\n",
                     "every line type, in order");
    check(webrtc::sdp_line_count(ok3) == 22 && webrtc::sdp_media_port(ok3, 0) == 9, "22 lines; a port with a count");
    check(webrtc::sdp_session_name(ok3) == "", "an empty session name");
}

// --- Candidates, fingerprints, extmaps, ssrc ----------------------------------------------------

fn candidates() {
    let c, ok = webrtc::sdp_parse_candidate("candidate:4234997325 1 udp 2043278322 192.168.0.56 44323 typ host");
    check(ok && c.foundation == "4234997325" && c.port == 44323 && c.generation == -1 && c.related_address == "", "a host candidate");
    check(webrtc::sdp_candidate_string(c) == "candidate:4234997325 1 udp 2043278322 192.168.0.56 44323 typ host", "written back");
    let r, rok = webrtc::sdp_parse_candidate(
        "a=candidate:1 1 UDP 1686052607 203.0.113.9 30000 typ relay raddr 0.0.0.0 rport 0 generation 2 ufrag abc network-cost 50");
    check(rok && r.transport == "UDP" && r.typ == "relay" && r.related_address == "0.0.0.0" && r.related_port == 0 &&
          r.generation == 2 && r.ufrag == "abc" && r.extensions == "network-cost 50", "a relay candidate, a= in front");
    check(webrtc::sdp_candidate_string(r) ==
          "candidate:1 1 UDP 1686052607 203.0.113.9 30000 typ relay raddr 0.0.0.0 rport 0 generation 2 ufrag abc network-cost 50",
          "written back");
    let b, bok = webrtc::sdp_parse_candidate("1 1 udp 1 2001:db8::1 9 typ host tcptype passive");
    check(bok && b.address == "2001:db8::1" && b.tcptype == "passive", "without candidate:, IPv6");
    var mine = webrtc::SdpCandidate { component: 1, priority: 2130706431, port: 5000, .. };
    mine.foundation.append("abc+/1");
    mine.address.append("192.0.2.1");
    mine.generation = 0;
    var s: u8[>..] = [];
    webrtc::sdp_format_candidate(s, mine);
    check(s == "abc+/1 1 udp 2130706431 192.0.2.1 5000 typ host generation 0", "a candidate written");
    let back, bok2 = webrtc::sdp_parse_candidate(s);
    check(bok2 && back.foundation == mine.foundation && back.priority == mine.priority && back.generation == 0, "and read back");
    for bad in ["candidate:1 1 udp 1 192.0.2.1 9 host",                 // no "typ"
                "candidate:1 1 udp 1 192.0.2.1 70000 typ host",         // port
                "candidate:1 0 udp 1 192.0.2.1 9 typ host",             // component 0
                "candidate:1 1 udp 4294967296 192.0.2.1 9 typ host",    // priority past 32 bits
                "candidate:1 1 udp 1 192.0.2.1 9 typ host generation",  // a name without a value
                "candidate:1 1 udp 1 192.0.2.1 9 typ host generation x",
                "candidate:1 1 udp 1 192.0.2.1 9 typ host rport x",
                "candidate:1 1 udp 1 192.0.2.1  9 typ host",            // two spaces
                "candidate:1-2 1 udp 1 192.0.2.1 9 typ host",           // a foundation byte
                "candidate:123456789012345678901234567890123 1 udp 1 192.0.2.1 9 typ host",
                "candidate:1 1 udp 1 192.0.2.1 9 typ"] {
        let x, xok = webrtc::sdp_parse_candidate(bad);
        check(!xok, str("refused: ", bad));
    }
}

fn fingerprints() {
    let f, ok = webrtc::sdp_parse_fingerprint("SHA-1 4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF:3E:5D:49:6B:19:E5:7C:AB");
    check(ok && f.algorithm == "sha-1" && f.digest.len == 20 && f.digest[0] == 0x4A && f.digest[19] == 0xAB, "sha-1");
    var s: u8[>..] = [];
    webrtc::sdp_format_fingerprint(s, f);
    check(s == "sha-1 4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF:3E:5D:49:6B:19:E5:7C:AB", "upper case written");
    for bad in ["sha-256", "sha-256 ", "sha-256 4A:A", "sha-256 4A-AD", "sha-256 4AAD", "sha-256 4A:GG", "sha-256 4A:AD:"] {
        let x, xok = webrtc::sdp_parse_fingerprint(bad);
        check(!xok, str("refused: ", bad));
    }
}

fn extmaps_and_ssrcs() {
    let e, ok = webrtc::sdp_parse_extmap("3/recvonly urn:ietf:params:rtp-hdrext:encrypt urn:ietf:params:rtp-hdrext:smpte-tc 25@600/24");
    check(ok && e.id == 3 && e.direction == webrtc::SDP_RECVONLY && e.uri == "urn:ietf:params:rtp-hdrext:encrypt" &&
          e.attributes == "urn:ietf:params:rtp-hdrext:smpte-tc 25@600/24", "an extmap with everything");
    var s: u8[>..] = [];
    webrtc::sdp_format_extmap(s, e);
    check(s == "3/recvonly urn:ietf:params:rtp-hdrext:encrypt urn:ietf:params:rtp-hdrext:smpte-tc 25@600/24", "written back");
    for bad in ["0 urn:x", "4096 urn:x", "1/sideways urn:x", "1", "x urn:x"] {
        let x, xok = webrtc::sdp_parse_extmap(bad);
        check(!xok, str("refused extmap: ", bad));
    }
    let ss, sok = webrtc::sdp_parse_ssrc("4294967295 cname:a:b");
    check(sok && ss.ssrc == 4294967295 && ss.attribute == "cname" && ss.value == "a:b", "an ssrc");
    let s2, sok2 = webrtc::sdp_parse_ssrc("4294967296 cname:x");
    check(!sok2, "an ssrc past 32 bits");
    let g, gok = webrtc::sdp_parse_ssrc_group("SIM 1 2 3");
    check(gok && g.semantics == "SIM" && g.ssrcs.len == 3, "ssrc-group:SIM");
    let rm, rok = webrtc::sdp_parse_rtpmap("96 VP8/90000/1/2");
    check(!rok, "an rtpmap with four parts");
    let rm2, rok2 = webrtc::sdp_parse_rtpmap("128 VP8/90000");
    check(!rok2, "a payload type past 127");
}

fn roles_and_directions() {
    check(webrtc::sdp_answer_setup(webrtc::SDP_SETUP_ACTPASS, webrtc::SDP_SETUP_ACTPASS) == webrtc::SDP_SETUP_ACTIVE &&
          webrtc::sdp_answer_setup(webrtc::SDP_SETUP_ACTPASS, webrtc::SDP_SETUP_PASSIVE) == webrtc::SDP_SETUP_PASSIVE &&
          webrtc::sdp_answer_setup(webrtc::SDP_SETUP_ACTIVE, webrtc::SDP_SETUP_ACTIVE) == webrtc::SDP_SETUP_PASSIVE &&
          webrtc::sdp_answer_setup(webrtc::SDP_SETUP_PASSIVE, webrtc::SDP_SETUP_PASSIVE) == webrtc::SDP_SETUP_ACTIVE &&
          webrtc::sdp_answer_setup(webrtc::SDP_SETUP_NONE, webrtc::SDP_SETUP_ACTIVE) == webrtc::SDP_SETUP_PASSIVE,
          "setup answered");
    let SR = webrtc::SDP_SENDRECV;
    let SO = webrtc::SDP_SENDONLY;
    let RO = webrtc::SDP_RECVONLY;
    let IN = webrtc::SDP_INACTIVE;
    // offered, wanted, answered
    let table: i64[3][16] = [[SR, SR, SR], [SR, SO, SO], [SR, RO, RO], [SR, IN, IN],
                             [SO, SR, RO], [SO, SO, IN], [SO, RO, RO], [SO, IN, IN],
                             [RO, SR, SO], [RO, SO, SO], [RO, RO, IN], [RO, IN, IN],
                             [IN, SR, IN], [IN, SO, IN], [IN, RO, IN], [IN, IN, IN]];
    for t in table {
        check(webrtc::sdp_answer_direction(t[0], t[1]) == t[2],
              str("answer to ", webrtc::sdp_direction_text(t[0]), " wanting ", webrtc::sdp_direction_text(t[1])));
    }
}

fn fmtp() {
    let h1 = "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f";
    check(webrtc::sdp_fmtp_match("H264", h1, "packetization-mode=1; profile-level-id=42E034"), "H264: another level matches");
    check(!webrtc::sdp_fmtp_match("H264", h1, "packetization-mode=1;profile-level-id=42001f"), "H264: another profile_iop");
    check(!webrtc::sdp_fmtp_match("h264", h1, "profile-level-id=42e01f"), "H264: packetization-mode 0 by default");
    check(webrtc::sdp_fmtp_match("VP9", "profile-id=0", ""), "VP9: profile 0 by default");
    check(!webrtc::sdp_fmtp_match("VP9", "profile-id=2", ""), "VP9: profile 2");
    check(webrtc::sdp_fmtp_match("opus", "minptime=10;useinbandfec=1", "useinbandfec=1;stereo=1"), "opus: common keys agree");
    check(!webrtc::sdp_fmtp_match("opus", "useinbandfec=1", "useinbandfec=0"), "opus: a common key differs");
    let a = webrtc::sdp_codec(111, "opus", 48000, 2, "");
    let b = webrtc::sdp_codec(100, "OPUS", 48000, 0, "");
    check(!webrtc::sdp_codec_match(a, b), "2 channels against none written");
    let c = webrtc::sdp_codec(0, "PCMU", 8000, 1, "");
    let e = webrtc::sdp_codec(0, "pcmu", 8000, 0, "");
    check(webrtc::sdp_codec_match(c, e), "1 channel and none written are the same");
}

// --- Builders --------------------------------------------------------------------------------

fn builders() {
    var d = webrtc::sdp_new(42, 7);
    let k = webrtc::sdp_add_media(d, "audio", 9, "UDP/TLS/RTP/SAVPF", "");
    // Added out of order, written in RFC 8866's.
    webrtc::sdp_add_attribute(d, k, "mid", "a");
    webrtc::sdp_add_line(d, k, 'b', "AS:30");
    webrtc::sdp_add_line(d, k, 'i', "speech");
    webrtc::sdp_add_attribute(d, -1, "group", "BUNDLE a");
    webrtc::sdp_add_line(d, -1, 'b', "CT:100");
    webrtc::sdp_add_line(d, -1, 'r', "7d 1h 0 25h");
    webrtc::sdp_add_line(d, -1, 'u', "http://example.com/");
    let pcmu = webrtc::sdp_codec(0, "PCMU", 8000, 0, "");
    webrtc::sdp_add_codec(d, k, pcmu);
    var opus = webrtc::sdp_codec(111, "opus", 48000, 2, "minptime=10");
    webrtc::sdp_codec_add_feedback(opus, "transport-cc");
    webrtc::sdp_add_codec(d, k, opus);
    webrtc::sdp_add_flag(d, k, "rtcp-mux");
    let v = webrtc::sdp_add_media(d, "video", 9, "UDP/TLS/RTP/SAVPF", "96");
    webrtc::sdp_add_attribute(d, v, "mid", "v");
    webrtc::sdp_add_line(d, k, 'k', "prompt");
    let want = """
        v=0
        o=- 42 7 IN IP4 0.0.0.0
        s=-
        u=http://example.com/
        b=CT:100
        t=0 0
        r=7d 1h 0 25h
        a=group:BUNDLE a
        m=audio 9 UDP/TLS/RTP/SAVPF 0 111
        i=speech
        c=IN IP4 0.0.0.0
        b=AS:30
        k=prompt
        a=mid:a
        a=rtpmap:0 PCMU/8000
        a=rtpmap:111 opus/48000/2
        a=fmtp:111 minptime=10
        a=rtcp-fb:111 transport-cc
        a=rtcp-mux
        m=video 9 UDP/TLS/RTP/SAVPF 96
        c=IN IP4 0.0.0.0
        a=mid:v
        """;
    let text = webrtc::sdp_string(d);
    if text != crlf(want) { print(text); }
    check(text == crlf(want), "built in RFC 8866's order");
    let back = parsed(text, "what the builder wrote parses");
    check(webrtc::sdp_string(back) == text, "and is written back unchanged");
    check(!d.overflow, "no overflow");

    webrtc::sdp_set_media_port(d, k, 0);
    check(webrtc::sdp_media_line(d, k) == "audio 0 UDP/TLS/RTP/SAVPF 0 111", "the port set to 0");
    webrtc::sdp_set_attribute(d, k, "mid", "b");
    check(webrtc::sdp_mid(d, k) == "b", "an attribute set");
    webrtc::sdp_add_attribute(d, k, "ssrc", "1 cname:x");
    webrtc::sdp_add_attribute(d, k, "ssrc", "1 msid:y z");
    webrtc::sdp_remove_attribute(d, k, "ssrc");
    check(!webrtc::sdp_has_attribute(d, k, "ssrc"), "attributes removed");
    check(webrtc::sdp_has_attribute(d, k, "rtcp-mux") && webrtc::sdp_mid(d, v) == "v", "the others kept");
}

fn overflow() {
    var d = webrtc::sdp_new(1, 1);
    let k = webrtc::sdp_add_media(d, "audio", 9, "RTP/AVP", "0");
    for i in webrtc::SDP_MAX_LINES { webrtc::sdp_add_attribute(d, k, "x", "y"); }
    check(d.overflow && d.lines.len == webrtc::SDP_MAX_LINES, "lines run out");
    var big: u8[>..] = [];
    big.append(HEAD);
    for i in 7000 { big.append("a=0123456789\r\n"); }
    let e, err, line = webrtc::sdp_parse(big);
    check(err == webrtc::SDP_ERR_TOO_BIG, "a description past SDP_MAX_TEXT or SDP_MAX_LINES");
}

// --- Offers and answers ------------------------------------------------------------------------

fn transport(ufrag: const u8[:]) -> webrtc::SdpTransport {
    var t = webrtc::SdpTransport { .. };
    t.ice_ufrag.append(ufrag);
    t.ice_pwd.append("0123456789abcdefghijkl");
    let f, ok = webrtc::sdp_parse_fingerprint("sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF");
    t.fingerprints.push(f);
    return t;
}

fn h264(pt: u8, mode: const u8[:], profile: const u8[:]) -> webrtc::SdpCodec {
    var c = webrtc::sdp_codec(pt, "H264", 90000, 0, str("level-asymmetry-allowed=1;packetization-mode=", mode, ";profile-level-id=", profile));
    webrtc::sdp_codec_add_feedback(c, "nack");
    webrtc::sdp_codec_add_feedback(c, "nack pli");
    webrtc::sdp_codec_add_feedback(c, "goog-remb");
    return c;
}

fn offer_sections() -> webrtc::SdpSection[>..] {
    var ss: webrtc::SdpSection[>..] = [];
    var a = webrtc::sdp_new_section("audio", "a0");
    a.codecs.push(webrtc::sdp_codec(111, "opus", 48000, 2, "minptime=10;useinbandfec=1"));
    a.codecs.push(webrtc::sdp_codec(8, "PCMA", 8000, 0, ""));
    a.extmaps.push(webrtc::sdp_extmap(1, "urn:ietf:params:rtp-hdrext:sdes:mid"));
    a.extmaps.push(webrtc::sdp_extmap(2, "urn:ietf:params:rtp-hdrext:ssrc-audio-level"));
    a.stream_id.append("s");
    a.track_id.append("t-audio");
    a.ssrc = 10;
    a.cname.append("me");
    ss.push(a);
    var v = webrtc::sdp_new_section("video", "v0");
    v.codecs.push(h264(102, "1", "42001f"));
    v.codecs.push(webrtc::sdp_codec(103, "rtx", 90000, 0, "apt=102"));
    v.codecs.push(h264(106, "1", "42e01f"));
    v.codecs.push(webrtc::sdp_codec(107, "rtx", 90000, 0, "apt=106"));
    v.codecs.push(webrtc::sdp_codec(98, "VP9", 90000, 0, "profile-id=2"));
    v.direction = webrtc::SDP_RECVONLY;
    ss.push(v);
    ss.push(webrtc::sdp_new_section("application", "d0"));
    var v2 = webrtc::sdp_new_section("video", "v1");
    v2.codecs.push(webrtc::sdp_codec(45, "AV1", 90000, 0, ""));
    ss.push(v2);
    return ss;
}

fn offer_answer() {
    var ot = transport("offerer");
    ot.end_of_candidates = true;
    var cands: webrtc::SdpCandidate[>..] = [];
    let c, cok = webrtc::sdp_parse_candidate("candidate:1 1 udp 2130706431 192.0.2.1 4000 typ host");
    cands.push(c);
    let sections = offer_sections();
    let offer, e = webrtc::sdp_create_offer(99, 1, ot, sections, cands);
    check(e == webrtc::SDP_OK, "an offer");
    let text = webrtc::sdp_string(offer);
    let o = parsed(text, "the offer parses");
    check(webrtc::sdp_media_count(o) == 4, "four sections offered");
    let mids, has = webrtc::sdp_bundle_group(o);
    check(has && mids.len == 4 && mids[0] == "a0" && mids[3] == "v1", "all in BUNDLE");
    for k in 4 {
        check(webrtc::sdp_setup(o, k) == webrtc::SDP_SETUP_ACTPASS && webrtc::sdp_ice_ufrag(o, k) == "offerer" &&
              webrtc::sdp_ice_trickle(o, k) && webrtc::sdp_end_of_candidates(o, k), "transport in each section");
        let cs, csok = webrtc::sdp_candidates(o, k);
        check(csok && cs.len == 1 && cs[0].port == 4000, "the candidate in each section");
    }
    check(webrtc::sdp_media_formats(o, 0) == "111 8" && webrtc::sdp_rtcp_mux(o, 0) && webrtc::sdp_rtcp_rsize(o, 0), "audio offered");
    check(webrtc::sdp_direction(o, 1) == webrtc::SDP_RECVONLY && webrtc::sdp_media_formats(o, 1) == "102 103 106 107 98",
          "video offered, recvonly");
    let st, tr, mok = webrtc::sdp_msid(o, 0);
    check(mok && st == "s" && tr == "t-audio", "the sender's msid");
    let ss, sok = webrtc::sdp_ssrcs(o, 0);
    check(sok && ss.len == 1 && ss[0].ssrc == 10 && ss[0].value == "me", "the sender's ssrc");
    let m1s, m1t, m1ok = webrtc::sdp_msid(o, 1);
    check(!m1ok, "no msid on a recvonly section");
    check(webrtc::sdp_media_kind(o, 2) == "application" && webrtc::sdp_media_proto(o, 2) == "UDP/DTLS/SCTP" &&
          webrtc::sdp_sctp_port(o, 2) == 5000 && webrtc::sdp_max_message_size(o, 2) == 262144, "the data channel offered");

    // The answerer: audio with PCMA and opus (its order), H264 in the
    // constrained baseline profile and VP8, a data channel, no AV1.
    var at = transport("answerer");
    at.setup = webrtc::SDP_SETUP_PASSIVE;
    var local: webrtc::SdpSection[>..] = [];
    var a = webrtc::sdp_new_section("audio", "");
    a.codecs.push(webrtc::sdp_codec(8, "PCMA", 8000, 0, ""));
    var op = webrtc::sdp_codec(109, "OPUS", 48000, 2, "useinbandfec=1");
    webrtc::sdp_codec_add_feedback(op, "transport-cc");
    a.codecs.push(op);
    a.extmaps.push(webrtc::sdp_extmap(5, "urn:ietf:params:rtp-hdrext:ssrc-audio-level"));
    a.extmaps.push(webrtc::sdp_extmap(6, "urn:ietf:params:rtp-hdrext:toffset"));
    a.direction = webrtc::SDP_RECVONLY;
    local.push(a);
    var v = webrtc::sdp_new_section("video", "");
    var lh = h264(96, "1", "42e034");
    lh.rtcp_fb.clear();
    webrtc::sdp_codec_add_feedback(lh, "nack");
    webrtc::sdp_codec_add_feedback(lh, "transport-cc");
    v.codecs.push(lh);
    v.codecs.push(webrtc::sdp_codec(97, "rtx", 90000, 0, "apt=96"));
    v.codecs.push(webrtc::sdp_codec(100, "VP8", 90000, 0, ""));
    v.stream_id.append("s2");
    v.track_id.append("t-video");
    v.ssrc = 20;
    v.rtx_ssrc = 21;
    local.push(v);
    var dc = webrtc::sdp_new_section("application", "");
    dc.max_message_size = 65536;
    local.push(dc);
    var v2 = webrtc::sdp_new_section("video", "");
    v2.codecs.push(webrtc::sdp_codec(100, "VP8", 90000, 0, ""));
    local.push(v2);

    let ans, ae = webrtc::sdp_create_answer(o, 7, 2, at, local, cands);
    check(ae == webrtc::SDP_OK, "an answer");
    let atext = webrtc::sdp_string(ans);
    let d = parsed(atext, "the answer parses");
    check(webrtc::sdp_media_count(d) == 4, "a section for each offered");
    for k in 4 { check(webrtc::sdp_mid(d, k) == webrtc::sdp_mid(o, k), "the offer's mids"); }
    let amids, ahas = webrtc::sdp_bundle_group(d);
    check(ahas && amids.len == 3 && amids[0] == "a0" && amids[1] == "v0" && amids[2] == "d0", "BUNDLE without the rejected section");

    // Audio: the answerer's order, the offer's payload types.
    let ac = webrtc::sdp_codecs(d, 0);
    check(ac.len == 2 && ac[0].name == "PCMA" && ac[0].payload_type == 8 && ac[1].name == "OPUS" && ac[1].payload_type == 111,
          "audio codecs: local order, offered payload types");
    check(ac[1].fmtp == "useinbandfec=1" && ac[1].rtcp_fb.len == 0, "the local fmtp; no feedback the offer lacked");
    check(webrtc::sdp_direction(d, 0) == webrtc::SDP_RECVONLY, "sendrecv offered, recvonly wanted");
    check(webrtc::sdp_setup(d, 0) == webrtc::SDP_SETUP_PASSIVE, "passive, as preferred");
    check(webrtc::sdp_ice_ufrag(d, 0) == "answerer" && webrtc::sdp_ice_pwd(d, 0) == "0123456789abcdefghijkl", "the answerer's ICE");
    let ex, eok = webrtc::sdp_extmaps(d, 0);
    check(eok && ex.len == 1 && ex[0].id == 2 && ex[0].uri == "urn:ietf:params:rtp-hdrext:ssrc-audio-level",
          "the extmap both know, with the offer's id");
    let ams, amt, amok = webrtc::sdp_msid(d, 0);
    check(!amok, "not sending audio: no msid");
    check(webrtc::sdp_rtcp_mux(d, 0) && webrtc::sdp_rtcp_rsize(d, 0), "rtcp-mux and rtcp-rsize, as offered");

    // Video: H264 42e0xx matched to 106 (not 102: another profile_iop),
    // its rtx 107, the common feedback; VP8 and VP9 not in common.
    let vc = webrtc::sdp_codecs(d, 1);
    check(vc.len == 2 && vc[0].payload_type == 106 && vc[0].name == "H264" && vc[1].payload_type == 107 &&
          vc[1].name == "rtx" && vc[1].fmtp == "apt=106", "H264 and its rtx with the offer's payload types");
    check(vc[0].rtcp_fb.len == 1 && vc[0].rtcp_fb[0] == "nack", "the feedback both list");
    check(webrtc::sdp_direction(d, 1) == webrtc::SDP_SENDONLY, "recvonly offered: sendonly");
    let vm, vt, vmok = webrtc::sdp_msid(d, 1);
    check(vmok && vm == "s2" && vt == "t-video", "sending video: msid");
    let groups, gok = webrtc::sdp_ssrc_groups(d, 1);
    check(gok && groups.len == 1 && groups[0].ssrcs.len == 2 && groups[0].ssrcs[0] == 20 && groups[0].ssrcs[1] == 21,
          "the FID group");

    // The data channel; the AV1 section rejected.
    check(webrtc::sdp_media_port(d, 2) == 9 && webrtc::sdp_sctp_port(d, 2) == 5000 && webrtc::sdp_max_message_size(d, 2) == 65536 &&
          !webrtc::sdp_has_attribute(d, 2, "max-message-size"), "the data channel accepted; 64K is the default");
    check(webrtc::sdp_media_port(d, 3) == 0 && webrtc::sdp_media_line(d, 3) == "video 0 UDP/TLS/RTP/SAVPF 45" &&
          !webrtc::sdp_has_attribute(d, 3, "ice-ufrag"), "no common codec: rejected");
    let cs3, cs3ok = webrtc::sdp_candidates(d, 3);
    check(cs3ok && cs3.len == 0, "no candidates in a rejected section");
    let cs0, cs0ok = webrtc::sdp_candidates(d, 0);
    check(cs0ok && cs0.len == 1 && !webrtc::sdp_end_of_candidates(d, 0), "candidates in an accepted one");

    // An answerer with only a data channel rejects the media; one with
    // nothing rejects everything and has no BUNDLE group.
    var only: webrtc::SdpSection[>..] = [];
    only.push(webrtc::sdp_new_section("application", "x"));
    let a2, ae2 = webrtc::sdp_create_answer(o, 7, 2, at, only, cands);
    check(ae2 == webrtc::SDP_OK && webrtc::sdp_media_port(a2, 0) == 0 && webrtc::sdp_media_port(a2, 1) == 0 &&
          webrtc::sdp_media_port(a2, 2) == 9 && webrtc::sdp_media_port(a2, 3) == 0, "only the data channel accepted");
    let m2, h2 = webrtc::sdp_bundle_group(a2);
    check(h2 && m2.len == 1 && m2[0] == "d0", "BUNDLE d0");
    var nothing: webrtc::SdpSection[>..] = [];
    let a3, ae3 = webrtc::sdp_create_answer(o, 7, 2, at, nothing, cands);
    let m3, h3 = webrtc::sdp_bundle_group(a3);
    check(ae3 == webrtc::SDP_OK && webrtc::sdp_media_count(a3) == 4 && !h3, "nothing accepted, no BUNDLE group");
    let back3 = parsed(webrtc::sdp_string(a3), "an answer rejecting everything parses");

    // A media section without codecs is not offered.
    var empty: webrtc::SdpSection[>..] = [];
    empty.push(webrtc::sdp_new_section("audio", "0"));
    let eo, ee = webrtc::sdp_create_offer(1, 1, ot, empty, cands);
    check(ee == webrtc::SDP_ERR_MEDIA, "no codecs: SDP_ERR_MEDIA");

    // Answering pion's offer: a=setup:actpass gets active by default.
    let po = parsed(embed_file("vectors/sdp/pion_offer.sdp"), "pion's offer");
    let at2 = transport("x");
    let a4, ae4 = webrtc::sdp_create_answer(po, 1, 1, at2, local, cands);
    check(ae4 == webrtc::SDP_OK && webrtc::sdp_setup(a4, 0) == webrtc::SDP_SETUP_ACTIVE, "actpass answered active");
    let a4v = webrtc::sdp_codecs(a4, 1);
    check(a4v.len == 4 && a4v[0].payload_type == 106 && a4v[1].payload_type == 107 && a4v[2].name == "VP8" &&
          a4v[2].payload_type == 96 && a4v[3].payload_type == 97, "pion's H264 42e01f, VP8, each with its rtx");
    check(webrtc::sdp_media_port(a4, 2) == 9 && webrtc::sdp_media_kind(a4, 2) == "application", "pion's data channel");
}

fn main() {
    pion_offer();
    trickle();
    pion_answer();
    pion_datachannel();
    browser();
    legacy_sctp();
    refusals();
    candidates();
    fingerprints();
    extmaps_and_ssrcs();
    roles_and_directions();
    fmtp();
    builders();
    overflow();
    offer_answer();
    print("sdp: ", checks, " checks");
}
