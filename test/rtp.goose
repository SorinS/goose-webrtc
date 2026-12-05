// RTP and RTCP: the packets pion/rtp and pion/rtcp wrote, with what pion
// read back from them (vectors/srtp/pion_packets.txt, from
// test/interop/srtp), read here to the same fields and written back to
// the same bytes; malformed headers refused; header extensions set,
// replaced and removed; sequence number arithmetic across the wrap; the
// Opus, VP8 and H.264 packetizers and depacketizers round trip; NACK
// pairs and transport-wide CC chunks built and read back.

import std;
import webrtc from "..";
import webrtc.rtp;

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

fn put_hex(out: u8[>..]&, b: const u8[:]) { for x in b { format_int(out, x, 16, 2, '0'); } }
fn put_x32(out: u8[>..]&, v: u32) { format_int(out, v, 16, 8, '0'); }

fn dup(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(b);
    return out;
}

// --- Summaries in the format of interop/srtp/main.go ---------------------------------

fn rtp_summary(p: const webrtc::RtpPacket&) -> u8[>..] {
    let h = p.header;
    var s: u8[>..] = [];
    format(s, "v=", h.version, " p=", h.padding, " x=", h.extension, " m=", h.marker, " pt=", h.payload_type,
           " seq=", h.sequence_number, " ts=", h.timestamp, " ssrc=");
    put_x32(s, h.ssrc);
    s.append(" csrc=[");
    for i in h.csrc.len {
        if i > 0 { s.push(' '); }
        put_x32(s, h.csrc[i]);
    }
    s.append("] profile=");
    format_int(s, h.extension_profile, 16, 4, '0');
    s.append(" ext=[");
    var first = true;
    for id in webrtc::rtp_extension_ids(h) {
        if !first { s.push(' '); }
        first = false;
        let e, ok = webrtc::rtp_get_extension(h, id);
        format(s, id, ":");
        put_hex(s, e);
    }
    format(s, "] pad=", h.padding_size, " payload=");
    put_hex(s, p.payload);
    return s;
}

fn put_reports(s: u8[>..]&, rs: const webrtc::RtcpReceptionReport[:]) {
    s.push('[');
    for i in rs.len {
        let r = rs[i];
        if i > 0 { s.push(' '); }
        put_x32(s, r.ssrc);
        format(s, "/", r.fraction_lost, "/", r.total_lost, "/", r.last_sequence_number, "/", r.jitter, "/");
        put_x32(s, r.last_sender_report);
        s.push('/');
        put_x32(s, r.delay);
    }
    s.push(']');
}

fn put_summary(s: u8[>..]&, p) {
    match p {
        SenderReport r => {
            s.append("SR ssrc=");
            put_x32(s, r.ssrc);
            s.append(" ntp=");
            format_uint(s, r.ntp_time, 16, 16, '0');
            format(s, " rtp=", r.rtp_time, " packets=", r.packet_count, " octets=", r.octet_count, " reports=");
            put_reports(s, r.reports);
            s.append(" ext=");
            put_hex(s, r.profile_extensions);
        },
        ReceiverReport r => {
            s.append("RR ssrc=");
            put_x32(s, r.ssrc);
            s.append(" reports=");
            put_reports(s, r.reports);
            s.append(" ext=");
            put_hex(s, r.profile_extensions);
        },
        SourceDescription d => {
            s.append("SDES");
            for c in d.chunks {
                s.push(' ');
                put_x32(s, c.source);
                s.push('[');
                var first = true;
                for it in c.items {
                    if !first { s.push(' '); }
                    first = false;
                    format(s, it.item_type, "=");
                    put_hex(s, it.text);
                }
                s.push(']');
            }
        },
        Goodbye g => {
            s.append("BYE [");
            for i in g.sources.len {
                if i > 0 { s.push(' '); }
                put_x32(s, g.sources[i]);
            }
            s.append("] reason=");
            put_hex(s, g.reason);
        },
        ApplicationDefined a => {
            format(s, "APP sub=", a.sub_type, " ssrc=");
            put_x32(s, a.ssrc);
            s.append(" name=");
            put_hex(s, a.name);
            s.append(" data=");
            put_hex(s, a.data);
        },
        TransportLayerNack n => {
            s.append("NACK sender=");
            put_x32(s, n.sender_ssrc);
            s.append(" media=");
            put_x32(s, n.media_ssrc);
            s.append(" [");
            for i in n.nacks.len {
                if i > 0 { s.push(' '); }
                format(s, n.nacks[i].packet_id, "/");
                format_int(s, n.nacks[i].lost_packets, 16, 4, '0');
            }
            s.push(']');
        },
        PictureLossIndication q => {
            s.append("PLI sender=");
            put_x32(s, q.sender_ssrc);
            s.append(" media=");
            put_x32(s, q.media_ssrc);
        },
        FullIntraRequest f => {
            s.append("FIR sender=");
            put_x32(s, f.sender_ssrc);
            s.append(" media=");
            put_x32(s, f.media_ssrc);
            s.append(" [");
            for i in f.fir.len {
                if i > 0 { s.push(' '); }
                put_x32(s, f.fir[i].ssrc);
                format(s, "/", f.fir[i].sequence_number);
            }
            s.push(']');
        },
        ReceiverEstimatedMaximumBitrate r => {
            s.append("REMB sender=");
            put_x32(s, r.sender_ssrc);
            format(s, " bitrate=", r.bitrate, " [");
            for i in r.ssrcs.len {
                if i > 0 { s.push(' '); }
                put_x32(s, r.ssrcs[i]);
            }
            s.push(']');
        },
        TransportLayerCC t => {
            s.append("TWCC sender=");
            put_x32(s, t.sender_ssrc);
            s.append(" media=");
            put_x32(s, t.media_ssrc);
            format(s, " base=", t.base_sequence_number, " count=", t.packet_status_count, " ref=", t.reference_time,
                   " fb=", t.fb_pkt_count, " statuses=");
            for x in webrtc::rtcp_tcc_statuses(t) { format(s, x); }
            s.append(" deltas=[");
            for i in t.deltas.len {
                if i > 0 { s.push(' '); }
                format(s, t.deltas[i]);
            }
            s.push(']');
        },
        Raw r => { format(s, "RAW pt=", r.bytes[1]); },
    }
}

// pion's packets: the same fields, and the same bytes written back.
fn pion_packets() {
    var nrtp = 0;
    var nrtcp = 0;
    for line in split(embed_file("vectors/srtp/pion_packets.txt"), '\n') {
        let bar = find(line, " | ");
        if bar < 0 { continue; }
        let w = words(line[..bar]);
        let want = line[bar + 3..];
        let b = unhex(w[1]);
        if w[0] == "rtp" {
            var p = webrtc::RtpPacket { header: webrtc::rtp_header(), payload: [] };
            check(webrtc::rtp_unmarshal(p, b), "pion RTP reads");
            let got = rtp_summary(p);
            if got != want { print("got  ", got); print("want ", want); }
            check(got == want, "pion RTP fields");
            var out: u8[>..] = [];
            check(webrtc::rtp_marshal_to(p.header, p.payload, out) && out == b, "pion RTP written back");
            check(webrtc::rtp_header_marshal_size(p.header) == p.header.payload_offset, "header size");
            nrtp++;
        } else {
            let pkts, ok = webrtc::rtcp_unmarshal(b);
            check(ok, "pion RTCP reads");
            var got: u8[>..] = [];
            var first = true;
            for q in pkts {
                if !first { got.append(" ; "); }
                first = false;
                put_summary(got, q);
            }
            if got != want { print("got  ", got); print("want ", want); }
            check(got == want, "pion RTCP fields");
            let out, ok2 = webrtc::rtcp_marshal(pkts);
            if out != b { print("wrote "); print(dup(w[1])); }
            check(ok2 && out == b, "pion RTCP written back");
            nrtcp++;
        }
    }
    print("pion: ", nrtp, " RTP and ", nrtcp, " RTCP packets read and written back");
}

// --- RTP headers ---------------------------------------------------------------------

fn headers() {
    var h = webrtc::rtp_header();
    // Too short, wrong version, CSRCs or extension past the end.
    let n1, ok1 = webrtc::rtp_header_unmarshal(h, unhex("80 60 00 01 00 00 00 02 00 00 00"));
    check(!ok1, "short header refused");
    let n2, ok2 = webrtc::rtp_header_unmarshal(h, unhex("40 60 00 01 00 00 00 02 00 00 00 03"));
    check(!ok2, "version 1 refused");
    let n3, ok3 = webrtc::rtp_header_unmarshal(h, unhex("82 60 00 01 00 00 00 02 00 00 00 03 00 00 00 04"));
    check(!ok3, "missing CSRC refused");
    let n4, ok4 = webrtc::rtp_header_unmarshal(h, unhex("90 60 00 01 00 00 00 02 00 00 00 03 be de 00 02 10 aa 00 00"));
    check(!ok4, "extension block past the end refused");
    // A one-byte element longer than its block.
    let n5, ok5 = webrtc::rtp_header_unmarshal(h, unhex("90 60 00 01 00 00 00 02 00 00 00 03 be de 00 01 13 aa bb cc"));
    check(!ok5, "extension element past the block refused");
    // ID 15 stops reading; padding bytes between elements are skipped.
    let n6, ok6 = webrtc::rtp_header_unmarshal(h, unhex("90 60 00 01 00 00 00 02 00 00 00 03 be de 00 02 00 10 aa f0 21 bb cc dd ff ff"));
    let e1, has1 = webrtc::rtp_get_extension(h, 1);
    let e2, has2 = webrtc::rtp_get_extension(h, 2);
    check(ok6 && n6 == 24 && has1 && e1 == unhex("aa") && !has2, "ID 15 stops, padding skipped");
    // An RFC 3550 block that is not RFC 8285's is one opaque extension.
    let n7, ok7 = webrtc::rtp_header_unmarshal(h, unhex("90 60 00 01 00 00 00 02 00 00 00 03 12 34 00 01 01 02 03 04 99"));
    let e0, has0 = webrtc::rtp_get_extension(h, 0);
    check(ok7 && n7 == 20 && h.extension_profile == 0x1234 && has0 && e0 == unhex("01020304"), "RFC 3550 extension");
    // Bad padding: a count of 0, or more than the payload.
    var p = webrtc::RtpPacket { header: webrtc::rtp_header(), payload: [] };
    check(!webrtc::rtp_unmarshal(p, unhex("a0 60 00 01 00 00 00 02 00 00 00 03 aa 00")), "padding count 0 refused");
    check(!webrtc::rtp_unmarshal(p, unhex("a0 60 00 01 00 00 00 02 00 00 00 03 aa 03")), "padding past the payload refused");
    check(webrtc::rtp_unmarshal(p, unhex("a0 60 00 01 00 00 00 02 00 00 00 03 aa 02")) && p.payload.len == 0 &&
          p.header.padding_size == 2, "padding taking the whole payload");
    // rtp_header_len agrees with the full read.
    let b = unhex("92 e0 69 8f d9 c2 93 da 1c 64 27 82 00 00 00 01 00 00 00 02 be de 00 01 10 30 00 00 01 02 03");
    let hl, okl = webrtc::rtp_header_len(b);
    let n8, ok8 = webrtc::rtp_header_unmarshal(h, b);
    check(okl && ok8 && hl == n8 && n8 == 28, "rtp_header_len");
    let s, e, okb = webrtc::rtp_payload_bounds(h, b);
    check(okb && s == 28 && e == b.len, "payload bounds");

    // Setting, replacing and removing extensions.
    var g = webrtc::rtp_header();
    g.ssrc = 5;
    check(webrtc::rtp_set_extension(g, 3, unhex("0102")) && g.extension_profile == webrtc::RTP_EXT_ONE_BYTE, "one-byte chosen");
    check(webrtc::rtp_set_extension(g, 4, unhex("aabbcc")), "second extension");
    check(webrtc::rtp_set_extension(g, 3, unhex("09")), "replaced");
    check(!webrtc::rtp_set_extension(g, 15, unhex("01")), "ID 15 refused in one-byte");
    check(!webrtc::rtp_set_extension(g, 5, unhex("00000000000000000000000000000000ff")), "17 bytes refused in one-byte");
    let ids = webrtc::rtp_extension_ids(g);
    let x3, h3 = webrtc::rtp_get_extension(g, 3);
    check(ids.len == 2 && ids[0] == 4 && ids[1] == 3 && h3 && x3 == unhex("09"), "extensions after replacing");
    var out: u8[>..] = [];
    check(webrtc::rtp_marshal_to(g, "pl", out), "marshal with extensions");
    check(out == unhex("90 00 00 00 00 00 00 00 00 00 00 05 be de 00 02 42 aa bb cc 30 09 00 00 70 6c"), "one-byte bytes");
    check(webrtc::rtp_del_extension(g, 4) && webrtc::rtp_del_extension(g, 3) && !g.extension, "all removed");
    check(!webrtc::rtp_del_extension(g, 3), "removing a missing one");
    // A first extension that needs the two-byte form gets it.
    var t = webrtc::rtp_header();
    check(webrtc::rtp_set_extension(t, 20, unhex("01")) && t.extension_profile == webrtc::RTP_EXT_TWO_BYTE, "two-byte chosen");
    check(webrtc::rtp_set_extension(t, 2, ""), "empty two-byte element");
    var out2: u8[>..] = [];
    check(webrtc::rtp_marshal_to(t, "", out2) && out2 == unhex("90 00 00 00 00 00 00 00 00 00 00 00 10 00 00 02 14 01 01 02 00 00 00 00"),
          "two-byte bytes");
    var q = webrtc::RtpPacket { header: webrtc::rtp_header(), payload: [] };
    check(webrtc::rtp_unmarshal(q, out2) && q.header.extensions.len == 2, "two-byte read back");
    let x2, hh2 = webrtc::rtp_get_extension(q.header, 2);
    check(hh2 && x2.len == 0, "empty element read back");
    // Padding on the way out.
    var pd = webrtc::rtp_header();
    pd.padding = true;
    var out3: u8[>..] = [];
    check(!webrtc::rtp_marshal_to(pd, "x", out3), "padding of size 0 refused");
    pd.padding_size = 3;
    check(webrtc::rtp_marshal_to(pd, "x", out3) && out3.len == 16 && out3[15] == 3 && out3[0] & 0x20 != 0, "padding written");
    print("headers ok");
}

// --- Sequence numbers ----------------------------------------------------------------

fn sequence_numbers() {
    check(webrtc::rtp_seq_diff(1, 65535) == 2 && webrtc::rtp_seq_diff(65535, 1) == -2, "diff across the wrap");
    check(webrtc::rtp_seq_newer(0, 65535) && !webrtc::rtp_seq_newer(65535, 0) && !webrtc::rtp_seq_newer(5, 5), "newer");
    var u = webrtc::rtp_seq_unwrapper();
    check(webrtc::rtp_unwrap_seq(u, 65534) == 65534, "first");
    check(webrtc::rtp_unwrap_seq(u, 65535) == 65535, "next");
    check(webrtc::rtp_unwrap_seq(u, 1) == 65537, "past the wrap");
    check(webrtc::rtp_unwrap_seq(u, 65533) == 65533, "late, from before it");
    check(webrtc::rtp_unwrap_seq(u, 2) == 65538, "on");
    for i in 3 * 65536 { webrtc::rtp_unwrap_seq(u, (i + 3) as! u16); }
    check(webrtc::rtp_unwrap_seq(u, 3) == 4 * 65536 + 3, "three wraps later");
    var t = webrtc::rtp_timestamp_unwrapper();
    check(webrtc::rtp_unwrap_timestamp(t, 0xfffffff0) == 0xfffffff0, "timestamp");
    check(webrtc::rtp_unwrap_timestamp(t, 0x10) == 0x100000010, "timestamp past the wrap");
    var s = webrtc::rtp_sequencer(65534);
    check(webrtc::rtp_next_seq(s) == 65534 && webrtc::rtp_next_seq(s) == 65535 && webrtc::rtp_next_seq(s) == 0 &&
          s.rollovers == 1, "sequencer wraps");
    var r = webrtc::rtp_random_sequencer();
    check(r.next < 0x8000, "random start below 2^15");
    print("sequence numbers ok");
}

// --- Packetizers ---------------------------------------------------------------------

// The payload of each packet, read back: in order, with the marker on the
// last and the sequence numbers consecutive from first.
fn payloads_of(pkts, first: u16, ts: u32) -> u8[][>..] {
    var out: u8[][>..] = [];
    var seq = first;
    var i = 0;
    for b in pkts {
        i++;
        var p = webrtc::RtpPacket { header: webrtc::rtp_header(), payload: [] };
        check(webrtc::rtp_unmarshal(p, b), "packetized packet reads");
        check(p.header.sequence_number == seq && p.header.timestamp == ts, "numbered and stamped");
        check(p.header.marker == (i == pkts.len), "marker on the last");
        seq = seq + 1;
        out.push(copy(p.payload));
    }
    return out;
}

fn opus() {
    var z = webrtc::rtp_packetizer(1200, 111, 0x1111, 48000, webrtc::rtp_sequencer(65535), 100);
    var op = webrtc::rtp_opus_payloader();
    let frame = unhex("fcff fe 01 02 03");
    let pkts = webrtc::rtp_packetize(z, op, frame, 960);
    check(pkts.len == 1 && z.timestamp == 1060 && z.sequencer.next == 0, "one Opus packet");
    for pl in payloads_of(pkts, 65535, 100) {
        let f, ok = webrtc::rtp_opus_depacketize(pl);
        check(ok && f == frame, "Opus frame back");
    }
    let none = webrtc::rtp_packetize(z, op, "", 960);
    check(none.len == 0, "empty frame, no packet");
    print("opus ok");
}

fn vp8() {
    var frame: u8[>..] = [];
    frame.push(0x10);                                // a key frame's first byte: bit 0 clear
    for i in 2999 { frame.push((i * 31) as! u8); }
    var z = webrtc::rtp_packetizer(1200, 96, 0x2222, 90000, webrtc::rtp_sequencer(10), 0);
    var vp = webrtc::rtp_vp8_payloader(true);
    vp.picture_id = 127;
    for round in 2 {
        let pkts = webrtc::rtp_packetize(z, vp, frame, 3000);
        check(pkts.len == 3, "three VP8 packets");
        var back: u8[>..] = [];
        var k = 0;
        for pl in payloads_of(pkts, (10 + 3 * round) as! u16, (3000 * round) as! u32) {
            check(pl.len <= 1200 - 12, "within the MTU");
            let d, ok = webrtc::rtp_vp8_depacketize(pl);
            check(ok && d.x && d.i && d.picture_id == (127 + round) as! u16, "descriptor read back");
            check(d.s == (k == 0) && webrtc::rtp_vp8_is_partition_head(pl) == (k == 0), "S on the first only");
            check(webrtc::rtp_vp8_is_keyframe(pl) == (k == 0), "key frame on the first");
            back.append(pl[d.payload_offset..]);
            k++;
        }
        check(back == frame, "VP8 frame reassembled");
    }
    check(vp.picture_id == 129, "PictureID advanced per frame");
    // Without PictureID: a one-byte descriptor.
    var plain = webrtc::rtp_vp8_payloader(false);
    let small = webrtc::rtp_payload(plain, 100, frame[..250]);
    check(small.len == 3, "MTU 100");
    for pl in small {
        let d, ok = webrtc::rtp_vp8_depacketize(pl);
        check(ok && !d.x && d.payload_offset == 1, "one-byte descriptor");
    }
    // A descriptor with all of X, I (15-bit, M set), L, T, K.
    let d1, ok1 = webrtc::rtp_vp8_depacketize(unhex("b0 f0 81 23 45 e3 99"));
    check(ok1 && d1.n && d1.s && d1.picture_id == 0x0123 && d1.tl0_pic_idx == 0x45 && d1.tid == 3 && d1.y &&
          d1.key_idx == 3 && d1.payload_offset == 6, "full descriptor");
    let d2, ok2 = webrtc::rtp_vp8_depacketize(unhex("90 80 81"));
    check(!ok2, "15-bit PictureID cut short");
    let d3, ok3 = webrtc::rtp_vp8_depacketize(unhex("10"));
    check(!ok3, "descriptor with no data");
    print("vp8 ok");
}

// An access unit: SPS, PPS, an AUD, an IDR slice too big for one packet,
// and a small slice, with 3- and 4-byte start codes.
fn h264_frame() -> u8[>..] {
    var f: u8[>..] = [];
    f.append(unhex("00 00 00 01 67 42 c0 1f 8c 8d 40"));
    f.append(unhex("00 00 01 68 ce 3c 80"));
    f.append(unhex("00 00 00 01 09 f0"));            // the AUD: dropped
    f.append(unhex("00 00 00 01 65 88 84"));
    for i in 5000 { f.push((i % 251 + 2) as! u8); }  // no 00 00 0x inside
    f.append(unhex("00 00 01 41 9a 02 03"));
    return f;
}

fn h264() {
    let frame = h264_frame();
    var z = webrtc::rtp_packetizer(1200, 102, 0x3333, 90000, webrtc::rtp_sequencer(65534), 7);
    var hp = webrtc::rtp_h264_payloader();
    let pkts = webrtc::rtp_packetize(z, hp, frame, 3000);
    // STAP-A (SPS, PPS), 5 FU-As for the 5003-byte IDR, the small slice.
    check(pkts.len == 7, "seven H.264 packets");
    var d = webrtc::rtp_h264_depacketizer();
    var au: u8[>..] = [];
    var k = 0;
    for pl in payloads_of(pkts, 65534, 7) {
        check(pl.len <= 1188, "within the MTU");
        if k == 0 { check(pl[0] & 0x1f == 24, "STAP-A first"); }
        if k >= 1 && k <= 5 {
            check(pl[0] & 0x1f == 28 && pl[0] & 0x60 == 0x60, "FU-A with the NRI");
            check(webrtc::rtp_h264_is_partition_head(pl) == (k == 1), "head on the FU-A start");
        }
        check(webrtc::rtp_h264_depacketize(d, pl, au), "depacketized");
        k++;
    }
    // Back as Annex B with 4-byte start codes, without the AUD.
    var want: u8[>..] = [];
    want.append(unhex("00 00 00 01 67 42 c0 1f 8c 8d 40 00 00 00 01 68 ce 3c 80 00 00 00 01 65 88 84"));
    for i in 5000 { want.push((i % 251 + 2) as! u8); }
    want.append(unhex("00 00 00 01 41 9a 02 03"));
    check(au == want, "H.264 access unit reassembled");
    // A fragment without its start is dropped; a restarted FU-A replaces
    // the cut one.
    var d2 = webrtc::rtp_h264_depacketizer();
    var out: u8[>..] = [];
    check(!webrtc::rtp_h264_depacketize(d2, unhex("7c 05 aa"), out) && out.len == 0, "orphan fragment dropped");
    check(webrtc::rtp_h264_depacketize(d2, unhex("7c 85 aa"), out), "FU-A start");
    check(webrtc::rtp_h264_depacketize(d2, unhex("7c 85 bb"), out), "FU-A start again");
    check(webrtc::rtp_h264_depacketize(d2, unhex("7c 45 cc"), out), "FU-A end");
    check(out == unhex("00 00 00 01 65 bb cc"), "the cut FU-A taken back out");
    check(!webrtc::rtp_h264_depacketize(d2, unhex("78 00 05 67"), out), "STAP-A cut short");
    check(!webrtc::rtp_h264_depacketize(d2, unhex("79 00"), out), "STAP-B refused");
    // An SPS too big to hold for a STAP-A goes alone, in FU-As.
    var big: u8[>..] = [];
    big.append(unhex("00 00 00 01 67"));
    for i in 1100 { big.push((i % 200 + 2) as! u8); }
    big.append(unhex("00 00 00 01 68 ce 3c 80 00 00 00 01 65 01 02"));
    var hp3 = webrtc::rtp_h264_payloader();
    let bp = webrtc::rtp_payload(hp3, 1000, big);
    var d3 = webrtc::rtp_h264_depacketizer();
    var au3: u8[>..] = [];
    for pl in bp { check(webrtc::rtp_h264_depacketize(d3, pl, au3), "big SPS depacketized"); }
    check(bp.len == 4 && au3 == big, "big SPS in FU-As, PPS and IDR after it");
    // A NAL unit with no start code at all is sent as one.
    var hp2 = webrtc::rtp_h264_payloader();
    let one = webrtc::rtp_payload(hp2, 1200, unhex("41 01 02"));
    check(one.len == 1, "bare NAL unit");
    print("h264 ok");
}

// --- RTCP ----------------------------------------------------------------------------

fn rtcp() {
    // Malformed compounds.
    let a, ok1 = webrtc::rtcp_unmarshal(unhex("81 c9 00 07 90 2f 9e 2e"));
    check(!ok1, "length past the end refused");
    let b, ok2 = webrtc::rtcp_unmarshal(unhex("41 c9 00 01 90 2f 9e 2e"));
    check(!ok2, "version 1 refused");
    let c, ok3 = webrtc::rtcp_unmarshal(unhex("81 c9 00 01 90 2f 9e 2e"));
    check(!ok3, "RR without its report refused");
    let d, ok4 = webrtc::rtcp_unmarshal(unhex("a1 ce 00 02 90 2f 9e 2e 00 00 00 00"));
    check(!ok4, "padding count 0 refused");
    let e, ok5 = webrtc::rtcp_unmarshal("");
    check(!ok5, "empty refused");
    let f, ok6 = webrtc::rtcp_unmarshal(unhex("81 ca 00 02 00 00 00 01 01 05 61 62"));
    check(!ok6, "SDES item past the end refused");

    // NACK pairs from lost sequence numbers, across the wrap.
    let seqs: u16[6] = [65534, 65535, 0, 14, 15, 40];
    let pairs = webrtc::rtcp_nack_pairs(seqs);
    // 65535, 0 and 14 are 1, 2 and 16 after 65534; 15 is 17 after, so it
    // starts the next pair.
    check(pairs.len == 3 && pairs[0].packet_id == 65534 && pairs[0].lost_packets == 0x8003 &&
          pairs[1].packet_id == 15 && pairs[1].lost_packets == 0 && pairs[2].packet_id == 40, "NACK pairs");
    var all: u16[>..] = [];
    for p in pairs { for s in webrtc::rtcp_nack_seqs(p) { all.push(s); } }
    check(all == seqs, "NACK pairs back to sequence numbers");

    // A compound of our own, written and read back: SR with a CNAME, a
    // REMB, a TWCC built from statuses.
    var pkts: webrtc::RtcpPacket..[>..] = [];
    pkts.push(webrtc::RtcpPacket.SenderReport {
        ssrc: 0x11, ntp_time: 0x0102030405060708, rtp_time: 9, packet_count: 10, octet_count: 11,
        reports: [], profile_extensions: "",
    });
    pkts.push(webrtc::RtcpPacket.SourceDescription { chunks: webrtc::rtcp_cname_chunk(0x11, "user@host") });
    pkts.push(webrtc::RtcpPacket.ReceiverEstimatedMaximumBitrate { sender_ssrc: 0x11, bitrate: 2500000, ssrcs: [0x22] });
    let statuses: u8[17] = [1, 1, 1, 1, 1, 1, 1, 1, 0, 2, 1, 0, 0, 1, 1, 1, 1];
    let deltas: i64[14] = [250, 500, 0, 63750, 1000, 1000, 1000, 1000, -2500, 750, 0, 250, 250, 63750];
    pkts.push(webrtc::RtcpPacket.TransportLayerCC {
        sender_ssrc: 0x11, media_ssrc: 0x22, base_sequence_number: 65530, packet_status_count: 17,
        reference_time: 0x123456, fb_pkt_count: 3, chunks: webrtc::rtcp_tcc_encode_chunks(statuses), deltas: deltas,
    });
    pkts.push(webrtc::RtcpPacket.Goodbye { sources: [0x11], reason: "done" });
    let bytes, okm = webrtc::rtcp_marshal(pkts);
    check(okm && bytes.len % 4 == 0, "own compound written");
    let back, okr = webrtc::rtcp_unmarshal(bytes);
    check(okr && back.len == 5, "own compound read");
    var i = 0;
    for q in back {
        match q {
            SenderReport r => { check(i == 0 && r.ntp_time == 0x0102030405060708 && r.reports.len == 0, "SR back"); },
            SourceDescription s => {
                var cname: u8[>..] = [];
                for ch in s.chunks { for it in ch.items { if it.item_type == webrtc::RTCP_SDES_CNAME { cname.append(it.text); } } }
                check(i == 1 && cname == "user@host", "CNAME back");
            },
            ReceiverEstimatedMaximumBitrate r => {
                // 2500000 = 610 << 12 exactly: no rounding.
                check(i == 2 && r.bitrate == 2500000 && r.ssrcs.len == 1 && r.ssrcs[0] == 0x22, "REMB back");
            },
            TransportLayerCC t => {
                check(i == 3 && webrtc::rtcp_tcc_statuses(t) == statuses && t.deltas == deltas, "TWCC back");
                check(t.chunks.len == 3, "TWCC chunks: run of 8, a 2-bit vector, a 1-bit one");
            },
            Goodbye g => { check(i == 4 && g.reason == "done", "BYE back"); },
            _ => { check(false, "unexpected packet"); },
        }
        i++;
    }
    let again, ok7 = webrtc::rtcp_marshal(back);
    check(ok7 && again == bytes, "written again, the same");
    let dest = webrtc::rtcp_destination_ssrcs(webrtc::RtcpPacket.PictureLossIndication { sender_ssrc: 1, media_ssrc: 2 });
    check(dest.len == 1 && dest[0] == 2, "destination SSRC");
    print("rtcp ok");
}

fn main() {
    pion_packets();
    headers();
    sequence_numbers();
    opus();
    vp8();
    h264();
    rtcp();
    print(checks, " checks");
}
