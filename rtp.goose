// webrtc.rtp: RTP and RTCP packets (RFC 3550), after Go's pion/rtp and
// pion/rtcp, and the packetizers of pion/rtp/codecs.
//
// RTP: the fixed header with its CSRCs, header extensions in RFC 8285's
// one-byte and two-byte forms (or RFC 3550's opaque block), padding;
// sequence number arithmetic and unwrapping; a packetizer that numbers
// and stamps the payloads of a payloader: Opus (one frame per packet),
// VP8 (RFC 7741's payload descriptor) and H.264 (RFC 6184, packetization
// mode 1: single NAL units, STAP-A, FU-A), each with its depacketizer.
//
// RTCP: compound packets read into RtcpPacket values and written back:
// sender and receiver reports, SDES, BYE, APP (RFC 3550), generic NACK,
// PLI and FIR (RFC 4585, 5104), REMB (draft-alvestrand-rmcat-remb) and
// transport-wide congestion control feedback
// (draft-holmer-rmcat-transport-wide-cc-extensions-01). Anything else is
// kept as raw bytes and written back unchanged. Reduced-size RTCP (RFC
// 5506) is read like any other: nothing requires a report first.
//
// Everything here is in the namespace webrtc beside the other layers, so
// its names carry Rtp/rtp_ or Rtcp/rtcp_ (the codecs' rtp_opus_, rtp_vp8_,
// rtp_h264_).

namespace webrtc;

import std;
import os;
import webrtc;

// --- Big-endian bytes ------------------------------------------------------------

fn rtp_be16(b: const u8[:], i: i64) -> u16 { (b[i] as u16) << 8 | b[i + 1] }
fn rtp_be24(b: const u8[:], i: i64) -> u32 { (b[i] as u32) << 16 | (b[i + 1] as u32) << 8 | b[i + 2] }
fn rtp_be32(b: const u8[:], i: i64) -> u32 {
    (b[i] as u32) << 24 | (b[i + 1] as u32) << 16 | (b[i + 2] as u32) << 8 | b[i + 3]
}
fn rtp_be64(b: const u8[:], i: i64) -> u64 { (rtp_be32(b, i) as u64) << 32 | rtp_be32(b, i + 4) }

fn rtp_put16(out: u8[>..]&, v: u16) { out.push((v >> 8) as! u8); out.push(v as! u8); }
fn rtp_put24(out: u8[>..]&, v: u32) { out.push((v >> 16) as! u8); out.push((v >> 8) as! u8); out.push(v as! u8); }
fn rtp_put32(out: u8[>..]&, v: u32) {
    out.push((v >> 24) as! u8); out.push((v >> 16) as! u8); out.push((v >> 8) as! u8); out.push(v as! u8);
}
fn rtp_put64(out: u8[>..]&, v: u64) { rtp_put32(out, (v >> 32) as! u32); rtp_put32(out, v as! u32); }

fn rtp_set16(b: u8[:], i: i64, v: u16) { b[i] = (v >> 8) as! u8; b[i + 1] = v as! u8; }
fn rtp_set32(b: u8[:], i: i64, v: u32) {
    b[i] = (v >> 24) as! u8; b[i + 1] = (v >> 16) as! u8; b[i + 2] = (v >> 8) as! u8; b[i + 3] = v as! u8;
}

// =================================================================================
// RTP
// =================================================================================

let RTP_VERSION: u8 = 2;
let RTP_HEADER_SIZE: i64 = 12;

// RFC 8285's header extension profiles: one-byte elements (IDs 1-14, 1-16
// bytes), two-byte ones (IDs 1-255, 0-255 bytes; the low 4 bits of the
// profile are "appbits", free for the application).
let RTP_EXT_ONE_BYTE: u16 = 0xbede;
let RTP_EXT_TWO_BYTE: u16 = 0x1000;

// How much of a header's extensions a header holds: elements, and their
// bytes all together. A packet with more is refused by rtp_header_unmarshal.
let RTP_MAX_EXTENSIONS: i64 = 32;
let RTP_MAX_EXTENSION_DATA: i64 = 1024;

// One header extension element: its ID (0 for RFC 3550's opaque block)
// and where its bytes are in the header's ext_data.
struct RtpExtension { id: u8, at: u16, len: u16 }

// An RTP header (RFC 3550 §5.1). Extensions are held in the header itself,
// so a header outlives the buffer it was read from. padding_size and
// payload_offset are what rtp_header_unmarshal and rtp_unmarshal found:
// the payload of a packet b is b[payload_offset..b.len - padding_size].
struct RtpHeader {
    version: u8 = 2,
    padding: bool = false,
    extension: bool = false,
    marker: bool = false,
    payload_type: u8 = 0,
    sequence_number: u16 = 0,
    timestamp: u32 = 0,
    ssrc: u32 = 0,
    csrc: u32[..15] = [],
    extension_profile: u16 = 0,
    extensions: RtpExtension[..32] = [],
    ext_data: u8[..1024] = [],
    padding_size: u8 = 0,
    payload_offset: i64 = 0,
}

// A whole packet: the header and a copy of the payload, without padding
// (header.padding_size bytes of it are written after the payload when
// header.padding is set).
struct RtpPacket {
    header: RtpHeader,
    payload: u8[>..],
}

fn rtp_header() -> RtpHeader { RtpHeader { .. } }

// The length of the RTP header at the start of b (fixed part, CSRCs and
// extension block), from the first bytes alone; false when b is shorter or
// not version 2. What SRTP needs of a header.
fn rtp_header_len(b: const u8[:]) -> i64, bool {
    if b.len < RTP_HEADER_SIZE || b[0] >> 6 != RTP_VERSION { return 0, false; }
    var n = RTP_HEADER_SIZE + 4 * (b[0] & 0x0f) as i64;
    if b[0] & 0x10 != 0 {
        if b.len < n + 4 { return 0, false; }
        n += 4 + 4 * rtp_be16(b, n + 2) as i64;
    }
    if b.len < n { return 0, false; }
    return n, true;
}

// Reads the header at the start of b into h: the header's length and true,
// or false when b is too short for it, is not version 2, or has an
// extension element that runs past the block (or more of them than the
// header holds). The padding is left to rtp_unmarshal.
fn rtp_header_unmarshal(h: RtpHeader&, b: const u8[:]) -> i64, bool {
    if b.len < RTP_HEADER_SIZE { return 0, false; }
    h.version = b[0] >> 6;
    if h.version != RTP_VERSION { return 0, false; }
    h.padding = b[0] & 0x20 != 0;
    h.extension = b[0] & 0x10 != 0;
    let cc = (b[0] & 0x0f) as i64;
    h.marker = b[1] & 0x80 != 0;
    h.payload_type = b[1] & 0x7f;
    h.sequence_number = rtp_be16(b, 2);
    h.timestamp = rtp_be32(b, 4);
    h.ssrc = rtp_be32(b, 8);
    var n = RTP_HEADER_SIZE + 4 * cc;
    if b.len < n { return 0, false; }
    h.csrc.clear();
    for i in cc { h.csrc.push(rtp_be32(b, RTP_HEADER_SIZE + 4 * i)); }
    h.extension_profile = 0;
    h.extensions.clear();
    h.ext_data.clear();
    h.padding_size = 0;
    if h.extension {
        if b.len < n + 4 { return 0, false; }
        h.extension_profile = rtp_be16(b, n);
        let end = n + 4 + 4 * rtp_be16(b, n + 2) as i64;
        if b.len < end { return 0, false; }
        var i = n + 4;
        n = end;
        let one = h.extension_profile == RTP_EXT_ONE_BYTE;
        let two = h.extension_profile & 0xfff0 == RTP_EXT_TWO_BYTE;
        if !one && !two {
            // RFC 3550 §5.3.1: one opaque block, kept as extension 0.
            if end - i > RTP_MAX_EXTENSION_DATA { return 0, false; }
            h.extensions.push(RtpExtension { id: 0, at: 0, len: (end - i) as! u16 });
            h.ext_data.append(b[i..end]);
            h.payload_offset = n;
            return n, true;
        }
        while i < end {
            if b[i] == 0 { i++; continue; }          // padding between elements
            var id: u8 = 0;
            var len: i64 = 0;
            if one {
                id = b[i] >> 4;
                len = (b[i] & 0x0f) as i64 + 1;
                i++;
                if id == 15 { break; }               // reserved: stop reading (RFC 8285 §4.2)
            } else {
                if i + 1 >= end { return 0, false; }
                id = b[i];
                len = b[i + 1];
                i += 2;
            }
            if i + len > end { return 0, false; }
            if h.extensions.len == RTP_MAX_EXTENSIONS || h.ext_data.len + len > RTP_MAX_EXTENSION_DATA {
                return 0, false;
            }
            h.extensions.push(RtpExtension { id: id, at: h.ext_data.len as! u16, len: len as! u16 });
            h.ext_data.append(b[i..i + len]);
            i += len;
        }
    }
    h.payload_offset = n;
    return n, true;
}

// The header's size when written.
fn rtp_header_marshal_size(h: const RtpHeader&) -> i64 {
    var n = RTP_HEADER_SIZE + 4 * h.csrc.len;
    if h.extension {
        var e = 0;
        for x in h.extensions {
            e += x.len;
            if h.extension_profile == RTP_EXT_ONE_BYTE { e += 1; }
            else if h.extension_profile & 0xfff0 == RTP_EXT_TWO_BYTE { e += 2; }
        }
        n += 4 + (e + 3) / 4 * 4;
    }
    return n;
}

// Appends the header to out; false (and nothing appended) when an
// extension does not fit its profile or an RFC 3550 block is not a whole
// number of words.
fn rtp_header_marshal_to(h: const RtpHeader&, out: u8[>..]&) -> bool {
    let one = h.extension_profile == RTP_EXT_ONE_BYTE;
    let two = h.extension_profile & 0xfff0 == RTP_EXT_TWO_BYTE;
    if h.extension {
        for x in h.extensions {
            if one && (x.id < 1 || x.id > 14 || x.len < 1 || x.len > 16) { return false; }
            if two && (x.id < 1 || x.len > 255) { return false; }
            if !one && !two && (x.len % 4 != 0 || h.extensions.len > 1) { return false; }
        }
    }
    var b0: u8 = (h.version << 6) | h.csrc.len as! u8;
    if h.padding { b0 |= 0x20; }
    if h.extension { b0 |= 0x10; }
    out.push(b0);
    out.push(if h.marker { 0x80 | h.payload_type } else { h.payload_type & 0x7f });
    rtp_put16(out, h.sequence_number);
    rtp_put32(out, h.timestamp);
    rtp_put32(out, h.ssrc);
    for c in h.csrc { rtp_put32(out, c); }
    if h.extension {
        rtp_put16(out, h.extension_profile);
        let len_at = out.len;
        rtp_put16(out, 0);
        let start = out.len;
        for x in h.extensions {
            let data = h.ext_data[(x.at as i64)..x.at + x.len];
            if one {
                out.push((x.id << 4) | (x.len - 1) as! u8);
            } else if two {
                out.push(x.id);
                out.push(x.len as! u8);
            }
            out.append(data);
        }
        while (out.len - start) % 4 != 0 { out.push(0); }
        rtp_set16(out, len_at, ((out.len - start) / 4) as! u16);
    }
    return true;
}

// The payload of extension id, and whether the header has it.
fn rtp_get_extension(h: const RtpHeader&, id: u8) -> const u8[:], bool {
    if h.extension {
        for x in h.extensions {
            if x.id == id { return h.ext_data[(x.at as i64)..x.at + x.len], true; }
        }
    }
    return h.ext_data[..0], false;
}

// The IDs of the header's extensions, in order.
fn rtp_extension_ids(h: const RtpHeader&) -> u8[..32] {
    var ids: u8[..32] = [];
    if h.extension { for x in h.extensions { ids.push(x.id); } }
    return ids;
}

// The header's extensions without id, ext_data compacted.
fn rtp_drop_extension(h: RtpHeader&, id: u8) -> bool {
    var exts: RtpExtension[..32] = [];
    var data: u8[..1024] = [];
    var found = false;
    for x in h.extensions {
        if x.id == id { found = true; continue; }
        exts.push(RtpExtension { id: x.id, at: data.len as! u16, len: x.len });
        data.append(h.ext_data[(x.at as i64)..x.at + x.len]);
    }
    h.extensions = exts;
    h.ext_data = data;
    return found;
}

// Sets extension id to payload, replacing one of the same ID. A header
// without extensions takes the one-byte profile when the element fits it
// (ID 1-14, 1-16 bytes), else the two-byte one; a header that has a
// profile keeps it, and an element that does not fit it is refused, as in
// pion. Under an RFC 3550 profile the only extension is ID 0, a whole
// number of words.
fn rtp_set_extension(h: RtpHeader&, id: u8, payload: const u8[:]) -> bool {
    if !h.extension {
        h.extension_profile = if id >= 1 && id <= 14 && payload.len >= 1 && payload.len <= 16 {
            RTP_EXT_ONE_BYTE
        } else {
            RTP_EXT_TWO_BYTE
        };
        h.extensions.clear();
        h.ext_data.clear();
    }
    let one = h.extension_profile == RTP_EXT_ONE_BYTE;
    let two = h.extension_profile & 0xfff0 == RTP_EXT_TWO_BYTE;
    if one && (id < 1 || id > 14 || payload.len < 1 || payload.len > 16) { return false; }
    if two && (id < 1 || payload.len > 255) { return false; }
    if !one && !two && (id != 0 || payload.len % 4 != 0) { return false; }
    rtp_drop_extension(h, id);
    if h.extensions.len == RTP_MAX_EXTENSIONS || h.ext_data.len + payload.len > RTP_MAX_EXTENSION_DATA {
        return false;
    }
    h.extensions.push(RtpExtension { id: id, at: h.ext_data.len as! u16, len: payload.len as! u16 });
    h.ext_data.append(payload);
    h.extension = true;
    return true;
}

// Removes extension id; the header loses its extension block with the
// last one. False when it had no such extension.
fn rtp_del_extension(h: RtpHeader&, id: u8) -> bool {
    if !h.extension { return false; }
    let found = rtp_drop_extension(h, id);
    if h.extensions.len == 0 {
        h.extension = false;
        h.extension_profile = 0;
    }
    return found;
}

// Reads a whole packet: the header, and the payload copied without its
// padding. False when the header does not read, or the padding count is
// zero or runs into the header.
fn rtp_unmarshal(p: RtpPacket&, b: const u8[:]) -> bool {
    let n, ok = rtp_header_unmarshal(p.header, b);
    if !ok { return false; }
    var end = b.len;
    if p.header.padding {
        if end <= n { return false; }
        p.header.padding_size = b[end - 1];
        if p.header.padding_size == 0 { return false; }
        end -= p.header.padding_size;
        if end < n { return false; }
    }
    p.payload.clear();
    p.payload.append(b[n..end]);
    return true;
}

// The bounds of the payload of the packet in b whose header h was read
// from it (rtp_header_unmarshal), with the padding taken off: start, end
// and true, or false for bad padding. h.padding_size is set.
fn rtp_payload_bounds(h: RtpHeader&, b: const u8[:]) -> i64, i64, bool {
    let n = h.payload_offset;
    var end = b.len;
    h.padding_size = 0;
    if h.padding {
        if end <= n || b[end - 1] == 0 { return 0, 0, false; }
        h.padding_size = b[end - 1];
        end -= h.padding_size;
        if end < n { return 0, 0, false; }
    }
    return n, end, true;
}

// Appends the packet with header h and payload to out: the padding (when
// h.padding) is h.padding_size - 1 zeros and the count. False when the
// header does not write or padding is set with a size of 0.
fn rtp_marshal_to(h: const RtpHeader&, payload: const u8[:], out: u8[>..]&) -> bool {
    if h.padding && h.padding_size == 0 { return false; }
    if !rtp_header_marshal_to(h, out) { return false; }
    out.append(payload);
    if h.padding {
        for i in h.padding_size as i64 - 1 { out.push(0); }
        out.push(h.padding_size);
    }
    return true;
}

fn rtp_marshal(p: const RtpPacket&) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = rtp_marshal_to(p.header, p.payload, out);
    return out, ok;
}

// --- Sequence numbers ------------------------------------------------------------

// How far sequence number a is ahead of b, -32768 to 32767 (RFC 1982's
// serial number arithmetic over 16 bits).
fn rtp_seq_diff(a: u16, b: u16) -> i64 {
    let d = (a - b) as i64;
    return if d >= 32768 { d - 65536 } else { d };
}

// Whether a comes after b.
fn rtp_seq_newer(a: u16, b: u16) -> bool { rtp_seq_diff(a, b) > 0 }

// Extends 16-bit sequence numbers to 64 bits, each taken as the nearest
// to the last one seen (forward or back). The first is returned as is,
// so a packet reordered from before it comes out negative.
struct RtpSeqUnwrapper { last: i64 = 0, started: bool = false }

fn rtp_seq_unwrapper() -> RtpSeqUnwrapper { RtpSeqUnwrapper { .. } }

fn rtp_unwrap_seq(u: RtpSeqUnwrapper&, seq: u16) -> i64 {
    if !u.started {
        u.started = true;
        u.last = seq;
        return u.last;
    }
    let v = u.last + rtp_seq_diff(seq, (u.last & 0xffff) as! u16);
    if v > u.last { u.last = v; }
    return v;
}

// The same for 32-bit RTP timestamps.
struct RtpTimestampUnwrapper { last: i64 = 0, started: bool = false }

fn rtp_timestamp_unwrapper() -> RtpTimestampUnwrapper { RtpTimestampUnwrapper { .. } }

fn rtp_unwrap_timestamp(u: RtpTimestampUnwrapper&, ts: u32) -> i64 {
    if !u.started {
        u.started = true;
        u.last = ts;
        return u.last;
    }
    var d = (ts - (u.last & 0xffffffff) as! u32) as i64;
    if d >= 0x80000000 { d -= 0x100000000; }
    let v = u.last + d;
    if v > u.last { u.last = v; }
    return v;
}

// Hands out consecutive sequence numbers and counts their wraps, as
// pion's Sequencer.
struct RtpSequencer { next: u16 = 0, rollovers: u64 = 0 }

fn rtp_sequencer(start: u16) -> RtpSequencer { RtpSequencer { next: start, rollovers: 0 } }

// A sequencer from a random start (RFC 3550 §5.1).
fn rtp_random_sequencer() -> RtpSequencer {
    var r: u8[2] = [0; 2];
    assert(::random_bytes(r));
    return rtp_sequencer(rtp_be16(r, 0) & 0x7fff);
}

fn rtp_next_seq(s: RtpSequencer&) -> u16 {
    let v = s.next;
    s.next = s.next + 1;
    if s.next == 0 { s.rollovers++; }
    return v;
}

// --- Packetizer --------------------------------------------------------------------

// Turns a payloader's payloads into numbered, stamped packets, as pion's
// Packetizer: the marker on the last packet of each frame, the timestamp
// advanced by the frame's samples after it.
struct RtpPacketizer {
    mtu: i64,
    payload_type: u8,
    ssrc: u32,
    sequencer: RtpSequencer,
    timestamp: u32,
    clock_rate: u32,
}

fn rtp_packetizer(mtu: i64, payload_type: u8, ssrc: u32, clock_rate: u32, seq: RtpSequencer, timestamp: u32) -> RtpPacketizer {
    RtpPacketizer { mtu: mtu, payload_type: payload_type, ssrc: ssrc, sequencer: seq, timestamp: timestamp, clock_rate: clock_rate }
}

fn rtp_packet_bytes(h: const RtpHeader&, payload: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    rtp_marshal_to(h, payload, out);
    return out;
}

// The packets of one frame, each written out whole. pl is any payloader
// here (RtpOpusPayloader, RtpVp8Payloader, RtpH264Payloader).
fn rtp_packetize<P>(z: RtpPacketizer&, pl: P&, frame: const u8[:], samples: u32) -> u8[][>..] {
    var out: u8[][>..] = [];
    let payloads = rtp_payload(pl, z.mtu - RTP_HEADER_SIZE, frame);
    var i = 0;
    for p in payloads {
        i++;
        var h = RtpHeader { .. };
        h.marker = i == payloads.len;
        h.payload_type = z.payload_type;
        h.sequence_number = rtp_next_seq(z.sequencer);
        h.timestamp = z.timestamp;
        h.ssrc = z.ssrc;
        out.push(rtp_packet_bytes(h, p));
    }
    z.timestamp = z.timestamp + samples;
    return out;
}

// --- Opus (RFC 7587) ---------------------------------------------------------------

// One Opus frame per packet, whatever the MTU.
struct RtpOpusPayloader { unused: bool = false }

fn rtp_opus_payloader() -> RtpOpusPayloader { RtpOpusPayloader { .. } }

fn rtp_payload(p: RtpOpusPayloader&, mtu: i64, frame: const u8[:]) -> u8[][>..] {
    var out: u8[][>..] = [];
    if frame.len > 0 { out.push(frame); }
    return out;
}

// The frame in an Opus packet's payload: all of it; false when empty.
fn rtp_opus_depacketize(payload: const u8[:]) -> const u8[:], bool {
    return payload, payload.len > 0;
}

// --- VP8 (RFC 7741) ----------------------------------------------------------------

// Splits a VP8 frame into payloads of at most mtu bytes, each behind a
// payload descriptor: S on the first, and with enable_picture_id a 7- or
// 15-bit PictureID that advances by one per frame.
struct RtpVp8Payloader { enable_picture_id: bool = false, picture_id: u16 = 0 }

fn rtp_vp8_payloader(enable_picture_id: bool) -> RtpVp8Payloader { RtpVp8Payloader { enable_picture_id: enable_picture_id, picture_id: 0 } }

fn rtp_payload(p: RtpVp8Payloader&, mtu: i64, frame: const u8[:]) -> u8[][>..] {
    var out: u8[][>..] = [];
    var desc: u8[..4] = [];
    desc.push(0);
    if p.enable_picture_id {
        desc[0] = 0x80;                              // X
        desc.push(0x80);                             // I
        if p.picture_id < 128 {
            desc.push(p.picture_id as! u8);
        } else {
            desc.push(0x80 | (p.picture_id >> 8) as! u8);   // M: 15 bits
            desc.push(p.picture_id as! u8);
        }
    }
    let room = mtu - desc.len;
    if room <= 0 || frame.len == 0 { return out; }
    var at = 0;
    while at < frame.len {
        let n = ::min(room, frame.len - at);
        out.push(rtp_vp8_fragment(desc, at == 0, frame[at..at + n]));
        at += n;
    }
    p.picture_id = (p.picture_id + 1) & 0x7fff;
    return out;
}

fn rtp_vp8_fragment(desc: const u8[:], first: bool, data: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(desc);
    if first { out[0] |= 0x10; }                     // S: the start of partition 0
    out.append(data);
    return out;
}

// A VP8 payload descriptor (RFC 7741 §4.2) and where the VP8 data starts.
struct RtpVp8Descriptor {
    x: bool = false,          // extended control bits present
    n: bool = false,          // non-reference frame
    s: bool = false,          // start of a VP8 partition
    pid: u8 = 0,              // partition index
    i: bool = false, l: bool = false, t: bool = false, k: bool = false,
    picture_id: u16 = 0,
    tl0_pic_idx: u8 = 0,
    tid: u8 = 0,
    y: bool = false,
    key_idx: u8 = 0,
    payload_offset: i64 = 0,
}

// Reads the descriptor at the start of payload; false when it runs past
// the end or leaves no VP8 data.
fn rtp_vp8_depacketize(payload: const u8[:]) -> RtpVp8Descriptor, bool {
    var d = RtpVp8Descriptor { .. };
    let n = payload.len;
    if n < 1 { return d, false; }
    d.x = payload[0] & 0x80 != 0;
    d.n = payload[0] & 0x20 != 0;
    d.s = payload[0] & 0x10 != 0;
    d.pid = payload[0] & 0x07;
    var i = 1;
    if d.x {
        if i >= n { return d, false; }
        d.i = payload[i] & 0x80 != 0;
        d.l = payload[i] & 0x40 != 0;
        d.t = payload[i] & 0x20 != 0;
        d.k = payload[i] & 0x10 != 0;
        i++;
    }
    if d.i {
        if i >= n { return d, false; }
        if payload[i] & 0x80 != 0 {
            if i + 1 >= n { return d, false; }
            d.picture_id = ((payload[i] & 0x7f) as u16) << 8 | payload[i + 1];
            i += 2;
        } else {
            d.picture_id = payload[i];
            i++;
        }
    }
    if d.l {
        if i >= n { return d, false; }
        d.tl0_pic_idx = payload[i];
        i++;
    }
    if d.t || d.k {
        if i >= n { return d, false; }
        if d.t {
            d.tid = payload[i] >> 6;
            d.y = payload[i] & 0x20 != 0;
        }
        if d.k { d.key_idx = payload[i] & 0x1f; }
        i++;
    }
    if i >= n { return d, false; }
    d.payload_offset = i;
    return d, true;
}

// Whether the payload starts a frame (S set, partition 0).
fn rtp_vp8_is_partition_head(payload: const u8[:]) -> bool {
    payload.len > 0 && payload[0] & 0x10 != 0 && payload[0] & 0x07 == 0
}

// Whether the payload starts a key frame: the frame's first byte has the
// inverse key frame flag clear (RFC 6386 §9.1).
fn rtp_vp8_is_keyframe(payload: const u8[:]) -> bool {
    let d, ok = rtp_vp8_depacketize(payload);
    return ok && d.s && d.pid == 0 && payload[d.payload_offset] & 0x01 == 0;
}

// --- H.264 (RFC 6184, packetization mode 1) -------------------------------------

let RTP_H264_NAL_STAP_A: u8 = 24;
let RTP_H264_NAL_FU_A: u8 = 28;
let RTP_H264_NAL_FU_B: u8 = 29;
let RTP_H264_NAL_SPS: u8 = 7;
let RTP_H264_NAL_PPS: u8 = 8;
let RTP_H264_NAL_AUD: u8 = 9;
let RTP_H264_NAL_FILLER: u8 = 12;

// Packs an Annex B access unit into payloads of at most mtu bytes: a NAL
// unit that fits goes alone, a bigger one in FU-A fragments; SPS and PPS
// are held and sent in one STAP-A before the next NAL unit, as pion does
// (alone when they do not fit one, or with disable_stap_a). AUD and
// filler data are dropped.
struct RtpH264Payloader {
    disable_stap_a: bool = false,
    sps: u8[..1024] = [],
    pps: u8[..1024] = [],
}

fn rtp_h264_payloader() -> RtpH264Payloader { RtpH264Payloader { .. } }

// The start of the next Annex B start code at or after `from` (b.len if
// none) and its length (3 or 4).
fn rtp_h264_next_start(b: const u8[:], from: i64) -> i64, i64 {
    var i = from;
    while i + 2 < b.len {
        if b[i + 2] > 1 { i += 3; continue; }
        if b[i] == 0 && b[i + 1] == 0 && b[i + 2] == 1 {
            if i > from && b[i - 1] == 0 { return i - 1, 4; }
            return i, 3;
        }
        i++;
    }
    return b.len, 0;
}

// Calls F(nal) on each NAL unit of an Annex B stream (no start code at
// all: the whole of b is one).
fn rtp_h264_each_nal<F>(b: const u8[:]) {
    let s0, l0 = rtp_h264_next_start(b, 0);
    if l0 == 0 {
        if b.len > 0 { F(b); }
        return;
    }
    var at = s0 + l0;
    loop {
        let s, l = rtp_h264_next_start(b, at);
        var end = s;
        if end > at { F(b[at..end]); }
        if l == 0 { break; }
        at = s + l;
    }
}

// SPS and PPS in one STAP-A (NRI 3).
fn rtp_h264_stap_a(sps: const u8[:], pps: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.push(0x78);
    rtp_put16(out, sps.len as! u16);
    out.append(sps);
    rtp_put16(out, pps.len as! u16);
    out.append(pps);
    return out;
}

fn rtp_h264_fu_a(nal_header: u8, fu_header: u8, data: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.push((nal_header & 0x60) | RTP_H264_NAL_FU_A);
    out.push(fu_header);
    out.append(data);
    return out;
}

// One NAL unit alone: whole when it fits, else in FU-A fragments (§5.8),
// the FU indicator keeping its NRI and the FU header its type, with S on
// the first fragment and E on the last.
fn rtp_h264_single(mtu: i64, nal: const u8[:], out: u8[][>..]&) {
    if nal.len <= mtu {
        out.push(nal);
        return;
    }
    let room = mtu - 2;
    if room <= 0 { return; }
    let t = nal[0] & 0x1f;
    var at = 1;
    while at < nal.len {
        let n = ::min(room, nal.len - at);
        var fh = t;
        if at == 1 { fh |= 0x80; }
        if at + n == nal.len { fh |= 0x40; }
        out.push(rtp_h264_fu_a(nal[0], fh, nal[at..at + n]));
        at += n;
    }
}

fn rtp_h264_emit(p: RtpH264Payloader&, mtu: i64, nal: const u8[:], out: u8[][>..]&) {
    if nal.len == 0 { return; }
    let t = nal[0] & 0x1f;
    if t == RTP_H264_NAL_AUD || t == RTP_H264_NAL_FILLER { return; }
    if !p.disable_stap_a {
        // An SPS or PPS too big to hold goes on its own, below.
        if t == RTP_H264_NAL_SPS && nal.len <= 1024 { p.sps.clear(); p.sps.append(nal); return; }
        if t == RTP_H264_NAL_PPS && nal.len <= 1024 { p.pps.clear(); p.pps.append(nal); return; }
        // The held ones before this unit: together in a STAP-A when both
        // are there and it fits, else each alone.
        if p.sps.len > 0 && p.pps.len > 0 && 5 + p.sps.len + p.pps.len <= mtu {
            out.push(rtp_h264_stap_a(p.sps, p.pps));
        } else {
            if p.sps.len > 0 { rtp_h264_single(mtu, p.sps, out); }
            if p.pps.len > 0 { rtp_h264_single(mtu, p.pps, out); }
        }
        p.sps.clear();
        p.pps.clear();
    }
    rtp_h264_single(mtu, nal, out);
}

fn rtp_payload(p: RtpH264Payloader&, mtu: i64, frame: const u8[:]) -> u8[][>..] {
    var out: u8[][>..] = [];
    rtp_h264_each_nal(frame) { nal => rtp_h264_emit(p, mtu, nal, out); };
    return out;
}

// Reassembles H.264 payloads into an Annex B stream (4-byte start codes):
// a single NAL unit or the units of a STAP-A at once, a FU-A's fragments
// as they come, the NAL unit complete at the fragment with E. The bytes go
// to the caller's buffer, so a frame is built where it will be used; a
// FU-A whose start was lost is dropped, and one cut short by a new start
// is taken back out of the buffer.
struct RtpH264Depacketizer { in_fua: bool = false, fua_start: i64 = 0 }

fn rtp_h264_depacketizer() -> RtpH264Depacketizer { RtpH264Depacketizer { .. } }

// Appends what payload holds to out; false for a malformed payload, a
// fragment without its start, or a type of packetization mode 1 does not
// use (STAP-B, MTAPs, FU-B).
fn rtp_h264_depacketize(d: RtpH264Depacketizer&, payload: const u8[:], out: u8[>..]&) -> bool {
    if payload.len < 1 { return false; }
    let t = payload[0] & 0x1f;
    if t >= 1 && t <= 23 {
        out.append([0, 0, 0, 1]);
        out.append(payload);
        return true;
    }
    if t == RTP_H264_NAL_STAP_A {
        // Check every length before appending anything.
        var i = 1;
        while i < payload.len {
            if i + 2 > payload.len { return false; }
            let n = rtp_be16(payload, i) as i64;
            if n == 0 || i + 2 + n > payload.len { return false; }
            i += 2 + n;
        }
        i = 1;
        while i < payload.len {
            let n = rtp_be16(payload, i) as i64;
            out.append([0, 0, 0, 1]);
            out.append(payload[i + 2..i + 2 + n]);
            i += 2 + n;
        }
        return true;
    }
    if t == RTP_H264_NAL_FU_A {
        if payload.len < 2 { return false; }
        let start = payload[1] & 0x80 != 0;
        let end = payload[1] & 0x40 != 0;
        if d.in_fua && out.len < d.fua_start { d.in_fua = false; }   // the caller emptied the buffer
        if start {
            if d.in_fua { out.resize(d.fua_start); }
            d.in_fua = true;
            d.fua_start = out.len;
            out.append([0, 0, 0, 1]);
            out.push((payload[0] & 0xe0) | (payload[1] & 0x1f));
        } else if !d.in_fua {
            return false;
        }
        out.append(payload[2..]);
        if end { d.in_fua = false; }
        return true;
    }
    return false;
}

// Whether a payload starts a NAL unit (rather than continuing a FU-A).
fn rtp_h264_is_partition_head(payload: const u8[:]) -> bool {
    if payload.len < 2 { return false; }
    let t = payload[0] & 0x1f;
    if t == RTP_H264_NAL_FU_A || t == RTP_H264_NAL_FU_B { return payload[1] & 0x80 != 0; }
    return true;
}

// =================================================================================
// RTCP
// =================================================================================

// Packet types (RFC 3550 §12.1, RFC 4585 §6.1, RFC 3611).
let RTCP_SR: u8 = 200;
let RTCP_RR: u8 = 201;
let RTCP_SDES: u8 = 202;
let RTCP_BYE: u8 = 203;
let RTCP_APP: u8 = 204;
let RTCP_RTPFB: u8 = 205;
let RTCP_PSFB: u8 = 206;
let RTCP_XR: u8 = 207;

// Feedback message types, in the count field of RTPFB and PSFB.
let RTCP_FMT_NACK: u8 = 1;            // RTPFB: generic NACK (RFC 4585 §6.2.1)
let RTCP_FMT_TCC: u8 = 15;            // RTPFB: transport-wide congestion control
let RTCP_FMT_PLI: u8 = 1;             // PSFB: picture loss indication (RFC 4585 §6.3.1)
let RTCP_FMT_SLI: u8 = 2;
let RTCP_FMT_FIR: u8 = 4;             // PSFB: full intra request (RFC 5104 §4.3.1)
let RTCP_FMT_AFB: u8 = 15;            // PSFB: application layer feedback (REMB)

// SDES item types (RFC 3550 §6.5).
let RTCP_SDES_END: u8 = 0;
let RTCP_SDES_CNAME: u8 = 1;
let RTCP_SDES_NAME: u8 = 2;
let RTCP_SDES_EMAIL: u8 = 3;
let RTCP_SDES_PHONE: u8 = 4;
let RTCP_SDES_LOC: u8 = 5;
let RTCP_SDES_TOOL: u8 = 6;
let RTCP_SDES_NOTE: u8 = 7;
let RTCP_SDES_PRIV: u8 = 8;

// Transport-wide CC packet status symbols.
let RTCP_TCC_NOT_RECEIVED: u8 = 0;
let RTCP_TCC_SMALL_DELTA: u8 = 1;     // a delta of 0 to 63.75 ms in one byte
let RTCP_TCC_LARGE_DELTA: u8 = 2;     // a signed delta in two bytes

// The common header of every RTCP packet: count is the reception report
// or source count, an APP's subtype or a feedback message's FMT; length
// is the packet's length in 32-bit words, minus one.
struct RtcpHeader { padding: bool = false, count: u8 = 0, packet_type: u8 = 0, length: u16 = 0 }

fn rtcp_header_unmarshal(b: const u8[:]) -> RtcpHeader, bool {
    var h = RtcpHeader { .. };
    if b.len < 4 || b[0] >> 6 != 2 { return h, false; }
    h.padding = b[0] & 0x20 != 0;
    h.count = b[0] & 0x1f;
    h.packet_type = b[1];
    h.length = rtp_be16(b, 2);
    return h, true;
}

// A reception report block (RFC 3550 §6.4.1). total_lost is 24 bits, as
// sent (a signed count).
struct RtcpReceptionReport {
    ssrc: u32 = 0,
    fraction_lost: u8 = 0,
    total_lost: u32 = 0,
    last_sequence_number: u32 = 0,    // the extended highest sequence number received
    jitter: u32 = 0,
    last_sender_report: u32 = 0,      // LSR: the middle 32 bits of the last SR's NTP time
    delay: u32 = 0,                   // DLSR, in 1/65536 s
}

struct RtcpSdesItem { item_type: u8, text: u8[] }
struct RtcpSdesChunk { source: u32, items: RtcpSdesItem[] }

// A NACK's lost packets: packet_id and each sequence number after it whose
// bit is set in lost_packets (bit i: packet_id + i + 1).
struct RtcpNackPair { packet_id: u16 = 0, lost_packets: u16 = 0 }

struct RtcpFirEntry { ssrc: u32 = 0, sequence_number: u8 = 0 }

// One RTCP packet of a compound packet, as pion/rtcp's types. Raw holds a
// packet of any other type (or feedback format) whole, header included.
// TransportLayerCC keeps its status chunks as sent (rtcp_tcc_statuses
// expands them per packet) and its receive deltas in microseconds.
enum RtcpPacket {
    SenderReport {
        ssrc: u32, ntp_time: u64, rtp_time: u32, packet_count: u32, octet_count: u32,
        reports: RtcpReceptionReport[], profile_extensions: u8[],
    },
    ReceiverReport { ssrc: u32, reports: RtcpReceptionReport[], profile_extensions: u8[] },
    SourceDescription { chunks: RtcpSdesChunk[] },
    Goodbye { sources: u32[], reason: u8[] },
    ApplicationDefined { sub_type: u8, ssrc: u32, name: u8[4], data: u8[] },
    TransportLayerNack { sender_ssrc: u32, media_ssrc: u32, nacks: RtcpNackPair[] },
    PictureLossIndication { sender_ssrc: u32, media_ssrc: u32 },
    FullIntraRequest { sender_ssrc: u32, media_ssrc: u32, fir: RtcpFirEntry[] },
    ReceiverEstimatedMaximumBitrate { sender_ssrc: u32, bitrate: u64, ssrcs: u32[] },
    TransportLayerCC {
        sender_ssrc: u32, media_ssrc: u32, base_sequence_number: u16, packet_status_count: u16,
        reference_time: u32, fb_pkt_count: u8, chunks: u16[], deltas: i64[],
    },
    Raw { bytes: u8[] },
}

// --- Reading -----------------------------------------------------------------------

fn rtcp_report(b: const u8[:], i: i64) -> RtcpReceptionReport {
    RtcpReceptionReport {
        ssrc: rtp_be32(b, i), fraction_lost: b[i + 4], total_lost: rtp_be24(b, i + 5),
        last_sequence_number: rtp_be32(b, i + 8), jitter: rtp_be32(b, i + 12),
        last_sender_report: rtp_be32(b, i + 16), delay: rtp_be32(b, i + 20),
    }
}

fn rtcp_reports(b: const u8[:], at: i64, n: i64) -> RtcpReceptionReport[>..] {
    var out: RtcpReceptionReport[>..] = [];
    for k in n { out.push(rtcp_report(b, at + 24 * k)); }
    return out;
}

// The end of the SDES chunk at b[at..] (the items, the null item and the
// padding to a word), or -1 when it runs past the end.
fn rtcp_sdes_chunk_end(b: const u8[:], at: i64) -> i64 {
    var i = at + 4;
    if i > b.len { return -1; }
    loop {
        if i >= b.len { return -1; }
        if b[i] == RTCP_SDES_END { break; }
        if i + 2 > b.len || i + 2 + b[i + 1] > b.len { return -1; }
        i += 2 + b[i + 1];
    }
    i++;
    while (i - at) % 4 != 0 { i++; }
    return if i > b.len { -1 } else { i };
}

fn rtcp_sdes_items(b: const u8[:], at: i64) -> RtcpSdesItem[>..] {
    var out: RtcpSdesItem[>..] = [];
    var i = at + 4;
    while b[i] != RTCP_SDES_END {
        let n: i64 = b[i + 1];
        out.push(RtcpSdesItem { item_type: b[i], text: b[i + 2..i + 2 + n] });
        i += 2 + n;
    }
    return out;
}

fn rtcp_sdes_chunks(b: const u8[:], n: i64) -> RtcpSdesChunk[>..] {
    var out: RtcpSdesChunk[>..] = [];
    var at = 0;
    for k in n {
        out.push(RtcpSdesChunk { source: rtp_be32(b, at), items: rtcp_sdes_items(b, at) });
        at = rtcp_sdes_chunk_end(b, at);
    }
    return out;
}

fn rtcp_u32s(b: const u8[:], at: i64, n: i64) -> u32[>..] {
    var out: u32[>..] = [];
    for k in n { out.push(rtp_be32(b, at + 4 * k)); }
    return out;
}

fn rtcp_nacks(b: const u8[:], at: i64) -> RtcpNackPair[>..] {
    var out: RtcpNackPair[>..] = [];
    var i = at;
    while i + 4 <= b.len {
        out.push(RtcpNackPair { packet_id: rtp_be16(b, i), lost_packets: rtp_be16(b, i + 2) });
        i += 4;
    }
    return out;
}

fn rtcp_firs(b: const u8[:], at: i64) -> RtcpFirEntry[>..] {
    var out: RtcpFirEntry[>..] = [];
    var i = at;
    while i + 8 <= b.len {
        out.push(RtcpFirEntry { ssrc: rtp_be32(b, i), sequence_number: b[i + 4] });
        i += 8;
    }
    return out;
}

// A transport-wide CC packet's status chunks, from b[at..]: how many
// chunks cover count packets, and how many bytes of deltas those have; -1
// when the chunks run past the end. A run-length chunk (top bit 0) is a
// 2-bit symbol and a 13-bit run; a status vector chunk (top bit 1) is 14
// 1-bit symbols (received or not, small deltas) or, with the next bit
// set, 7 2-bit ones.
fn rtcp_tcc_scan(b: const u8[:], at: i64, count: i64) -> i64, i64 {
    var done = 0;
    var chunks = 0;
    var delta_bytes = 0;
    var i = at;
    while done < count {
        if i + 2 > b.len { return -1, 0; }
        let c = rtp_be16(b, i);
        if c & 0x8000 == 0 {
            let sym = (c >> 13) & 3;
            let n = ::min((c & 0x1fff) as i64, count - done);
            if sym == 1 { delta_bytes += n; } else if sym == 2 { delta_bytes += 2 * n; }
            done += n;
        } else if c & 0x4000 == 0 {
            for k in ::min(14, count - done) {
                if (c >> (13 - k) as! u16) & 1 != 0 { delta_bytes++; }
            }
            done += ::min(14, count - done);
        } else {
            for k in ::min(7, count - done) {
                let sym = (c >> (12 - 2 * k) as! u16) & 3;
                if sym == 1 { delta_bytes++; } else if sym == 2 { delta_bytes += 2; }
            }
            done += ::min(7, count - done);
        }
        chunks++;
        i += 2;
    }
    return chunks, delta_bytes;
}

// The status of each of the count packets the chunks cover, in order.
fn rtcp_tcc_expand(chunks: const u16[:], count: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for c in chunks {
        if out.len >= count { break; }
        if c & 0x8000 == 0 {
            let sym = ((c >> 13) & 3) as! u8;
            for k in ::min((c & 0x1fff) as i64, count - out.len) { out.push(sym); }
        } else if c & 0x4000 == 0 {
            for k in ::min(14, count - out.len) { out.push(((c >> (13 - k) as! u16) & 1) as! u8); }
        } else {
            for k in ::min(7, count - out.len) { out.push(((c >> (12 - 2 * k) as! u16) & 3) as! u8); }
        }
    }
    return out;
}

fn rtcp_tcc_chunks(b: const u8[:], at: i64, n: i64) -> u16[>..] {
    var out: u16[>..] = [];
    for k in n { out.push(rtp_be16(b, at + 2 * k)); }
    return out;
}

// The receive deltas, in microseconds (units of 250 µs on the wire).
fn rtcp_tcc_deltas(statuses: const u8[:], b: const u8[:], at: i64) -> i64[>..] {
    var out: i64[>..] = [];
    var i = at;
    for s in statuses {
        if s == RTCP_TCC_SMALL_DELTA {
            out.push(250 * b[i] as i64);
            i++;
        } else if s == RTCP_TCC_LARGE_DELTA {
            out.push(250 * (rtp_be16(b, i) as! i16) as i64);
            i += 2;
        }
    }
    return out;
}

// Whether the packet of type pt and count (FMT) with this body (after the
// 4-byte header, padding removed) reads as its type. Types not known here
// always do, as Raw.
fn rtcp_body_ok(pt: u8, count: u8, body: const u8[:]) -> bool {
    let rc = count as i64;
    if pt == RTCP_SR { return body.len >= 24 + 24 * rc; }
    if pt == RTCP_RR { return body.len >= 4 + 24 * rc; }
    if pt == RTCP_SDES {
        var at = 0;
        for k in rc {
            at = rtcp_sdes_chunk_end(body, at);
            if at < 0 { return false; }
        }
        return true;
    }
    if pt == RTCP_BYE {
        if body.len < 4 * rc { return false; }
        if body.len > 4 * rc { return 4 * rc + 1 + body[4 * rc] <= body.len; }
        return true;
    }
    if pt == RTCP_APP { return body.len >= 8; }
    if pt == RTCP_RTPFB {
        if body.len < 8 { return false; }
        if count == RTCP_FMT_TCC {
            if body.len < 16 { return false; }
            let n, d = rtcp_tcc_scan(body, 16, rtp_be16(body, 10));
            return n >= 0 && 16 + 2 * n + d <= body.len;
        }
        return true;
    }
    if pt == RTCP_PSFB {
        if body.len < 8 { return false; }
        if count == RTCP_FMT_AFB && rtcp_is_remb(body) {
            return body.len >= 16 + 4 * body[12];
        }
        return true;
    }
    return true;
}

fn rtcp_is_remb(body: const u8[:]) -> bool { body.len >= 16 && body[8..12] == "REMB" }

// The packet b (header included, length checked) with body b[4..end].
fn rtcp_parse(h: const RtcpHeader&, b: const u8[:], end: i64) -> RtcpPacket.. {
    let body = b[4..end];
    let rc = h.count as i64;
    if h.packet_type == RTCP_SR {
        return RtcpPacket.SenderReport {
            ssrc: rtp_be32(body, 0), ntp_time: rtp_be64(body, 4), rtp_time: rtp_be32(body, 12),
            packet_count: rtp_be32(body, 16), octet_count: rtp_be32(body, 20),
            reports: rtcp_reports(body, 24, rc), profile_extensions: body[24 + 24 * rc..],
        };
    }
    if h.packet_type == RTCP_RR {
        return RtcpPacket.ReceiverReport {
            ssrc: rtp_be32(body, 0), reports: rtcp_reports(body, 4, rc), profile_extensions: body[4 + 24 * rc..],
        };
    }
    if h.packet_type == RTCP_SDES { return RtcpPacket.SourceDescription { chunks: rtcp_sdes_chunks(body, rc) }; }
    if h.packet_type == RTCP_BYE {
        let at = 4 * rc;
        let reason = if body.len > at { body[at + 1..at + 1 + body[at]] } else { body[at..at] };
        return RtcpPacket.Goodbye { sources: rtcp_u32s(body, 0, rc), reason: reason };
    }
    if h.packet_type == RTCP_APP {
        return RtcpPacket.ApplicationDefined {
            sub_type: h.count, ssrc: rtp_be32(body, 0), name: [body[4], body[5], body[6], body[7]], data: body[8..],
        };
    }
    if h.packet_type != RTCP_RTPFB && h.packet_type != RTCP_PSFB { return RtcpPacket.Raw { bytes: b }; }
    let sender = rtp_be32(body, 0);              // feedback: at least 8 bytes (rtcp_body_ok)
    let media = rtp_be32(body, 4);
    if h.packet_type == RTCP_RTPFB && h.count == RTCP_FMT_NACK {
        return RtcpPacket.TransportLayerNack { sender_ssrc: sender, media_ssrc: media, nacks: rtcp_nacks(body, 8) };
    }
    if h.packet_type == RTCP_RTPFB && h.count == RTCP_FMT_TCC {
        let count = rtp_be16(body, 10);
        let n, d = rtcp_tcc_scan(body, 16, count);
        let chunks = rtcp_tcc_chunks(body, 16, n);
        return RtcpPacket.TransportLayerCC {
            sender_ssrc: sender, media_ssrc: media, base_sequence_number: rtp_be16(body, 8), packet_status_count: count,
            reference_time: rtp_be24(body, 12), fb_pkt_count: body[15], chunks: chunks,
            deltas: rtcp_tcc_deltas(rtcp_tcc_expand(chunks, count), body, 16 + 2 * n),
        };
    }
    if h.packet_type == RTCP_PSFB && h.count == RTCP_FMT_PLI {
        return RtcpPacket.PictureLossIndication { sender_ssrc: sender, media_ssrc: media };
    }
    if h.packet_type == RTCP_PSFB && h.count == RTCP_FMT_FIR {
        return RtcpPacket.FullIntraRequest { sender_ssrc: sender, media_ssrc: media, fir: rtcp_firs(body, 8) };
    }
    if h.packet_type == RTCP_PSFB && h.count == RTCP_FMT_AFB && rtcp_is_remb(body) {
        // BR Exp (6 bits) and Mantissa (18 bits): mantissa << exp, held at
        // 2^64 - 1 when bigger.
        let e = body[13] >> 2;
        let m: u64 = ((body[13] & 3) as u64) << 16 | (body[14] as u64) << 8 | body[15];
        let br = if m != 0 && e as i64 > 63 - 17 && m >> (64 - e as! u64) != 0 { 0xffffffffffffffff } else { m << e };
        return RtcpPacket.ReceiverEstimatedMaximumBitrate { sender_ssrc: sender, bitrate: br, ssrcs: rtcp_u32s(body, 16, body[12]) };
    }
    return RtcpPacket.Raw { bytes: b };
}

// The packets of a compound RTCP packet (or a single one), in order; false
// when a header is not version 2, a length runs past the end, padding is
// bad, or a packet of a known type is malformed. Each packet's length is
// its header's; the padding of one with P set (the last byte its count)
// is not part of the typed packet.
fn rtcp_unmarshal(b: const u8[:]) -> RtcpPacket..[>..], bool {
    var out: RtcpPacket..[>..] = [];
    // Check everything first, so the packets are only built from good input.
    var i = 0;
    while i < b.len {
        let h, ok = rtcp_header_unmarshal(b[i..]);
        if !ok { return out, false; }
        let n = 4 * (h.length as i64 + 1);
        if i + n > b.len { return out, false; }
        var end = n;
        if h.padding {
            let padlen: i64 = b[i + n - 1];
            if padlen == 0 || padlen > n - 4 { return out, false; }
            end = n - padlen;
        }
        if !rtcp_body_ok(h.packet_type, h.count, b[i + 4..i + end]) { return out, false; }
        i += n;
    }
    if b.len == 0 { return out, false; }
    i = 0;
    while i < b.len {
        let h, ok = rtcp_header_unmarshal(b[i..]);
        let n = 4 * (h.length as i64 + 1);
        let end = if h.padding { n - b[i + n - 1] } else { n };
        out.push(rtcp_parse(h, b[i..i + n], end));
        i += n;
    }
    return out, true;
}

// --- Writing -----------------------------------------------------------------------

// Starts a packet: the header with its length to be filled in by
// rtcp_finish. Returns where it starts.
fn rtcp_begin(out: u8[>..]&, count: u8, pt: u8) -> i64 {
    let at = out.len;
    out.push(0x80 | (count & 0x1f));
    out.push(pt);
    rtp_put16(out, 0);
    return at;
}

// Ends the packet started at `at`: padding to a 32-bit word, with P set
// and the count in the last byte, and the length.
fn rtcp_finish(out: u8[>..]&, at: i64) {
    let padlen = (4 - (out.len - at) % 4) % 4;
    if padlen > 0 {
        for k in padlen - 1 { out.push(0); }
        out.push(padlen as! u8);
        out[at] |= 0x20;
    }
    rtp_set16(out, at + 2, ((out.len - at) / 4 - 1) as! u16);
}

fn rtcp_put_report(out: u8[>..]&, r: const RtcpReceptionReport&) {
    rtp_put32(out, r.ssrc);
    out.push(r.fraction_lost);
    rtp_put24(out, r.total_lost & 0xffffff);
    rtp_put32(out, r.last_sequence_number);
    rtp_put32(out, r.jitter);
    rtp_put32(out, r.last_sender_report);
    rtp_put32(out, r.delay);
}

// Each case appends its packet; false when a count does not fit its field.
fn rtcp_put(p: const RtcpPacket.SenderReport&, out: u8[>..]&) -> bool {
    if p.reports.len > 31 { return false; }
    let at = rtcp_begin(out, p.reports.len as! u8, RTCP_SR);
    rtp_put32(out, p.ssrc);
    rtp_put64(out, p.ntp_time);
    rtp_put32(out, p.rtp_time);
    rtp_put32(out, p.packet_count);
    rtp_put32(out, p.octet_count);
    for r in p.reports { rtcp_put_report(out, r); }
    out.append(p.profile_extensions);
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.ReceiverReport&, out: u8[>..]&) -> bool {
    if p.reports.len > 31 { return false; }
    let at = rtcp_begin(out, p.reports.len as! u8, RTCP_RR);
    rtp_put32(out, p.ssrc);
    for r in p.reports { rtcp_put_report(out, r); }
    out.append(p.profile_extensions);
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.SourceDescription&, out: u8[>..]&) -> bool {
    if p.chunks.len > 31 { return false; }
    for c in p.chunks { for it in c.items { if it.text.len > 255 || it.item_type == RTCP_SDES_END { return false; } } }
    let at = rtcp_begin(out, p.chunks.len as! u8, RTCP_SDES);
    for c in p.chunks {
        let start = out.len;
        rtp_put32(out, c.source);
        for it in c.items {
            out.push(it.item_type);
            out.push(it.text.len as! u8);
            out.append(it.text);
        }
        // The null item, and null octets to the next word (RFC 3550 §6.5).
        out.push(0);
        while (out.len - start) % 4 != 0 { out.push(0); }
    }
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.Goodbye&, out: u8[>..]&) -> bool {
    if p.sources.len > 31 || p.reason.len > 255 { return false; }
    let at = rtcp_begin(out, p.sources.len as! u8, RTCP_BYE);
    for s in p.sources { rtp_put32(out, s); }
    if p.reason.len > 0 {
        out.push(p.reason.len as! u8);
        out.append(p.reason);
        while (out.len - at) % 4 != 0 { out.push(0); }
    }
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.ApplicationDefined&, out: u8[>..]&) -> bool {
    if p.sub_type > 31 { return false; }
    let at = rtcp_begin(out, p.sub_type, RTCP_APP);
    rtp_put32(out, p.ssrc);
    out.append(p.name);
    out.append(p.data);
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.TransportLayerNack&, out: u8[>..]&) -> bool {
    let at = rtcp_begin(out, RTCP_FMT_NACK, RTCP_RTPFB);
    rtp_put32(out, p.sender_ssrc);
    rtp_put32(out, p.media_ssrc);
    for n in p.nacks { rtp_put16(out, n.packet_id); rtp_put16(out, n.lost_packets); }
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.PictureLossIndication&, out: u8[>..]&) -> bool {
    let at = rtcp_begin(out, RTCP_FMT_PLI, RTCP_PSFB);
    rtp_put32(out, p.sender_ssrc);
    rtp_put32(out, p.media_ssrc);
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.FullIntraRequest&, out: u8[>..]&) -> bool {
    let at = rtcp_begin(out, RTCP_FMT_FIR, RTCP_PSFB);
    rtp_put32(out, p.sender_ssrc);
    rtp_put32(out, p.media_ssrc);
    for f in p.fir { rtp_put32(out, f.ssrc); out.push(f.sequence_number); out.push(0); out.push(0); out.push(0); }
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.ReceiverEstimatedMaximumBitrate&, out: u8[>..]&) -> bool {
    if p.ssrcs.len > 255 { return false; }
    let at = rtcp_begin(out, RTCP_FMT_AFB, RTCP_PSFB);
    rtp_put32(out, p.sender_ssrc);
    rtp_put32(out, 0);                               // media source: 0 for REMB
    out.append("REMB");
    // The bitrate as an 18-bit mantissa and 6-bit exponent, rounded down.
    var m = p.bitrate;
    var e: u8 = 0;
    while m >= (1 << 18) { m >>= 1; e++; }
    out.push(p.ssrcs.len as! u8);
    out.push((e << 2) | (m >> 16) as! u8);
    out.push((m >> 8) as! u8);
    out.push(m as! u8);
    for s in p.ssrcs { rtp_put32(out, s); }
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.TransportLayerCC&, out: u8[>..]&) -> bool {
    let statuses = rtcp_tcc_expand(p.chunks, p.packet_status_count);
    var deltas = 0;
    for s in statuses { if s == RTCP_TCC_SMALL_DELTA || s == RTCP_TCC_LARGE_DELTA { deltas++; } }
    if statuses.len != p.packet_status_count || deltas != p.deltas.len { return false; }
    let at = rtcp_begin(out, RTCP_FMT_TCC, RTCP_RTPFB);
    rtp_put32(out, p.sender_ssrc);
    rtp_put32(out, p.media_ssrc);
    rtp_put16(out, p.base_sequence_number);
    rtp_put16(out, p.packet_status_count);
    rtp_put24(out, p.reference_time & 0xffffff);
    out.push(p.fb_pkt_count);
    for c in p.chunks { rtp_put16(out, c); }
    var k = 0;
    for s in statuses {
        if s == RTCP_TCC_SMALL_DELTA {
            out.push((p.deltas[k] / 250) as! u8);
            k++;
        } else if s == RTCP_TCC_LARGE_DELTA {
            rtp_put16(out, (p.deltas[k] / 250) as! u16);
            k++;
        }
    }
    rtcp_finish(out, at);
    return true;
}

fn rtcp_put(p: const RtcpPacket.Raw&, out: u8[>..]&) -> bool {
    out.append(p.bytes);
    return true;
}

// Appends one packet; false (with out as it was) when it does not write.
fn rtcp_marshal_to(p, out: u8[>..]&) -> bool {
    let mark = out.len;
    if rtcp_put(p, out) { return true; }
    out.resize(mark);
    return false;
}

// One packet, written out.
fn rtcp_marshal_packet(p) -> u8[>..] {
    var out: u8[>..] = [];
    rtcp_marshal_to(p, out);
    return out;
}

// A compound packet of all of pkts (an RtcpPacket..[>..] or other array of
// them); false when one does not write.
fn rtcp_marshal(pkts) -> u8[>..], bool {
    var out: u8[>..] = [];
    var ok = true;
    for p in pkts { if !rtcp_marshal_to(p, out) { ok = false; } }
    return out, ok;
}

// --- Helpers -------------------------------------------------------------------

// The SSRCs a packet is about (pion's DestinationSSRC): the reports'
// sources, the SDES chunks' and BYE's sources, the media source of
// feedback, REMB's list.
fn rtcp_destination_ssrcs(p) -> u32[>..] {
    var out: u32[>..] = [];
    rtcp_dest(p, out);
    return out;
}

fn rtcp_dest(r: const RtcpPacket.SenderReport&, out: u32[>..]&) { for x in r.reports { out.push(x.ssrc); } out.push(r.ssrc); }
fn rtcp_dest(r: const RtcpPacket.ReceiverReport&, out: u32[>..]&) { for x in r.reports { out.push(x.ssrc); } }
fn rtcp_dest(s: const RtcpPacket.SourceDescription&, out: u32[>..]&) { for c in s.chunks { out.push(c.source); } }
fn rtcp_dest(g: const RtcpPacket.Goodbye&, out: u32[>..]&) { for x in g.sources { out.push(x); } }
fn rtcp_dest(a: const RtcpPacket.ApplicationDefined&, out: u32[>..]&) { out.push(a.ssrc); }
fn rtcp_dest(n: const RtcpPacket.TransportLayerNack&, out: u32[>..]&) { out.push(n.media_ssrc); }
fn rtcp_dest(q: const RtcpPacket.PictureLossIndication&, out: u32[>..]&) { out.push(q.media_ssrc); }
fn rtcp_dest(f: const RtcpPacket.FullIntraRequest&, out: u32[>..]&) { for e in f.fir { out.push(e.ssrc); } }
fn rtcp_dest(r: const RtcpPacket.ReceiverEstimatedMaximumBitrate&, out: u32[>..]&) { for x in r.ssrcs { out.push(x); } }
fn rtcp_dest(t: const RtcpPacket.TransportLayerCC&, out: u32[>..]&) { out.push(t.media_ssrc); }
fn rtcp_dest(r: const RtcpPacket.Raw&, out: u32[>..]&) {}

// The SDES CNAME of ssrc (RFC 3550 §6.5.1) as a packet.
fn rtcp_cname_chunk(ssrc: u32, cname: const u8[:]) -> RtcpSdesChunk[>..] {
    var out: RtcpSdesChunk[>..] = [];
    out.push(RtcpSdesChunk { source: ssrc, items: rtcp_cname_items(cname) });
    return out;
}

fn rtcp_cname_items(cname: const u8[:]) -> RtcpSdesItem[>..] {
    var out: RtcpSdesItem[>..] = [];
    out.push(RtcpSdesItem { item_type: RTCP_SDES_CNAME, text: cname });
    return out;
}

// NACK pairs for a run of lost sequence numbers in order (pion's
// NackPairsFromSequenceNumbers): each pair the first of up to 17 within
// 16 after it.
fn rtcp_nack_pairs(seqs: const u16[:]) -> RtcpNackPair[>..] {
    var out: RtcpNackPair[>..] = [];
    var k = 0;
    while k < seqs.len {
        var pair = RtcpNackPair { packet_id: seqs[k], lost_packets: 0 };
        k++;
        while k < seqs.len {
            let d = (seqs[k] - pair.packet_id) as i64;
            if d < 1 || d > 16 { break; }
            pair.lost_packets |= (1 as u16) << (d - 1) as! u16;
            k++;
        }
        out.push(pair);
    }
    return out;
}

// The sequence numbers a NACK pair reports lost.
fn rtcp_nack_seqs(n: RtcpNackPair) -> u16[..17] {
    var out: u16[..17] = [];
    out.push(n.packet_id);
    for i in 16 {
        if (n.lost_packets >> i as! u16) & 1 != 0 { out.push(n.packet_id + (i + 1) as! u16); }
    }
    return out;
}

// Per-packet statuses of a transport-wide CC packet.
fn rtcp_tcc_statuses(p: const RtcpPacket.TransportLayerCC&) -> u8[>..] {
    return rtcp_tcc_expand(p.chunks, p.packet_status_count);
}

// Status chunks for a run of statuses, as libwebrtc chooses them: a
// run-length chunk for 7 or more equal statuses in a row, else a status
// vector of 14 one-bit symbols when the next 14 (or the rest) need no
// large delta, else 7 two-bit ones.
fn rtcp_tcc_encode_chunks(statuses: const u8[:]) -> u16[>..] {
    var out: u16[>..] = [];
    var i = 0;
    while i < statuses.len {
        var run = 1;
        while i + run < statuses.len && statuses[i + run] == statuses[i] && run < 0x1fff { run++; }
        if run >= 7 || i + run == statuses.len && run == statuses.len - i && run > 1 {
            out.push(((statuses[i] as u16) << 13) | run as! u16);
            i += run;
            continue;
        }
        let n14 = ::min(14, statuses.len - i);
        var small = true;
        for k in n14 { if statuses[i + k] > 1 { small = false; } }
        if small {
            var c: u16 = 0x8000;
            for k in n14 { c |= (statuses[i + k] as u16) << (13 - k) as! u16; }
            out.push(c);
            i += n14;
        } else {
            let n7 = ::min(7, statuses.len - i);
            var c: u16 = 0xc000;
            for k in n7 { c |= (statuses[i + k] as u16) << (12 - 2 * k) as! u16; }
            out.push(c);
            i += n7;
        }
    }
    return out;
}
