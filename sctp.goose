// webrtc.sctp: SCTP (RFC 9260) as WebRTC uses it (RFC 8831 §6), carried
// in DTLS (RFC 8261) or any other datagram transport, after Go's
// pion/sctp. The association is sans-IO, as goose-quic's Conn: it takes
// the packets that arrive and the time (sctp_recv), gives the packets to
// send (sctp_poll), and says when it next wants to be woken
// (sctp_next_timeout, then sctp_on_timeout); a driver carries the
// packets. Times are microseconds; start the clock above 0, which
// sctp_next_timeout gives for never. An association is about 3 MB: hold
// it on the heap (in a [>..] array), not in a stack frame. Messages are
// written to a stream (sctp_send) and read in the
// order they became deliverable (sctp_read).
//
// What it does: the four-way handshake with a state cookie (HMAC-SHA256
// under a secret of the association's own, with a lifetime), started by
// either side or by both at once, as both WebRTC peers do (the INITs
// cross, §5.2.1); DATA with fragmentation and reassembly, ordered and
// unordered delivery per stream; SACK with gap blocks and duplicate
// TSNs, delayed by 200 ms or sent at every second packet, at once on a
// gap; the RTO from RTT samples (§6.3), T3-rtx, fast retransmit on three
// miss indications, slow start and congestion avoidance, the peer's
// receiver window with zero-window probes; HEARTBEAT on an idle
// association and its answer; ABORT, SHUTDOWN, SHUTDOWN ACK and SHUTDOWN
// COMPLETE, ERROR; partial reliability (RFC 3758: a limit on a message's
// retransmissions or on its lifetime, FORWARD TSN); stream reset (RFC
// 6525: the outgoing SSN reset request and its response, which closes a
// data channel), the reverse direction reset in turn as RFC 8831 §6.7
// asks. What it does not: I-DATA and interleaving, multi-homing (one
// path), the restart of an established association by a new INIT (a
// duplicate INIT is ignored), adding streams, zero checksums (RFC 9653).
//
// Capacities are fixed: SCTP_SEND_CAP bytes queued to send (a message
// that does not fit is refused with SCTP_ERR_FULL until some is
// acknowledged), SCTP_RECV_CAP bytes held received (out of order, being
// reassembled, or not yet read), at most SCTP_MAX_OUT chunks queued and
// SCTP_MAX_IN held. Times are microseconds. TSNs are kept unwrapped, as
// i64, and go out as their low 32 bits.
//
//   var a = webrtc::sctp_client(webrtc::sctp_config(), now);
//   loop { let p = webrtc::sctp_poll(a, now); if p.len == 0 { break; } send(p); }
//   webrtc::sctp_recv(a, packet, now);
//   if webrtc::sctp_established(a) { webrtc::sctp_send(a, 1, webrtc::SCTP_PPID_BINARY, data, false, 0, 0, now); }
//   let sid, ppid = webrtc::sctp_read(a, out);

namespace webrtc;

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import crypto.bignum.hmac;

// The port both WebRTC peers use unless SDP's a=sctp-port says otherwise.
let SCTP_PORT: i64 = 5000;

// A DTLS 1.2 record with AES-GCM: a 13-byte header, an 8-byte explicit
// nonce and a 16-byte tag. The default packet is what 1200 bytes of UDP
// payload leave after it.
let SCTP_DTLS_OVERHEAD: i64 = 37;
let SCTP_DEFAULT_MTU: i64 = 1200 - 37;

let SCTP_COMMON_HEADER: i64 = 12;
let SCTP_DATA_HEADER: i64 = 16;

// Chunk types (§3.2; RFC 3758, 6525).
let SCTP_CHUNK_DATA = 0;
let SCTP_CHUNK_INIT = 1;
let SCTP_CHUNK_INIT_ACK = 2;
let SCTP_CHUNK_SACK = 3;
let SCTP_CHUNK_HEARTBEAT = 4;
let SCTP_CHUNK_HEARTBEAT_ACK = 5;
let SCTP_CHUNK_ABORT = 6;
let SCTP_CHUNK_SHUTDOWN = 7;
let SCTP_CHUNK_SHUTDOWN_ACK = 8;
let SCTP_CHUNK_ERROR = 9;
let SCTP_CHUNK_COOKIE_ECHO = 10;
let SCTP_CHUNK_COOKIE_ACK = 11;
let SCTP_CHUNK_SHUTDOWN_COMPLETE = 14;
let SCTP_CHUNK_RECONFIG = 130;
let SCTP_CHUNK_FORWARD_TSN = 192;

// DATA chunk flags.
let SCTP_FLAG_E = 1;               // the message's last fragment
let SCTP_FLAG_B = 2;               // its first
let SCTP_FLAG_U = 4;               // unordered
let SCTP_FLAG_I = 8;               // the receiver should SACK at once (RFC 7053)
let SCTP_FLAG_T = 1;               // ABORT, SHUTDOWN COMPLETE: the tag is reflected

// Parameter types.
let SCTP_PARAM_HEARTBEAT_INFO = 1;
let SCTP_PARAM_STATE_COOKIE = 7;
let SCTP_PARAM_UNRECOGNIZED = 8;
let SCTP_PARAM_OUT_RESET = 13;           // Outgoing SSN Reset Request
let SCTP_PARAM_RECONFIG_RESPONSE = 16;
let SCTP_PARAM_SUPPORTED_EXTENSIONS = 0x8008;
let SCTP_PARAM_FORWARD_TSN_SUPPORTED = 0xc000;

// Error causes (§3.3.10).
let SCTP_CAUSE_INVALID_STREAM = 1;
let SCTP_CAUSE_STALE_COOKIE = 3;
let SCTP_CAUSE_UNRECOGNIZED_CHUNK = 6;
let SCTP_CAUSE_INVALID_PARAM = 7;
let SCTP_CAUSE_NO_USER_DATA = 9;
let SCTP_CAUSE_USER_ABORT = 12;
let SCTP_CAUSE_PROTOCOL_VIOLATION = 13;

// RE-CONFIG results (RFC 6525 §4.4).
let SCTP_RESULT_NOTHING = 0;
let SCTP_RESULT_PERFORMED = 1;
let SCTP_RESULT_DENIED = 2;
let SCTP_RESULT_BAD_SEQ = 5;
let SCTP_RESULT_IN_PROGRESS = 6;

// Payload protocol identifiers of WebRTC (RFC 8831 §8).
let SCTP_PPID_DCEP: u32 = 50;
let SCTP_PPID_STRING: u32 = 51;
let SCTP_PPID_STRING_PARTIAL: u32 = 52;      // deprecated
let SCTP_PPID_BINARY: u32 = 53;
let SCTP_PPID_BINARY_PARTIAL: u32 = 54;      // deprecated
let SCTP_PPID_STRING_EMPTY: u32 = 56;
let SCTP_PPID_BINARY_EMPTY: u32 = 57;

// A message's partial reliability, as DCEP's channel types have it.
let SCTP_REL_RELIABLE = 0;
let SCTP_REL_REXMIT = 1;           // rel_value: retransmissions at most
let SCTP_REL_TIMED = 2;            // rel_value: milliseconds from sctp_send

// The association's states (§4). CLOSED is both where a server waits for
// an INIT and where an association ends; sctp_closed tells them apart.
let SCTP_CLOSED = 0;
let SCTP_COOKIE_WAIT = 1;
let SCTP_COOKIE_ECHOED = 2;
let SCTP_ESTABLISHED = 3;
let SCTP_SHUTDOWN_PENDING = 4;
let SCTP_SHUTDOWN_SENT = 5;
let SCTP_SHUTDOWN_RECEIVED = 6;
let SCTP_SHUTDOWN_ACK_SENT = 7;

// sctp_send's results.
let SCTP_OK = 0;
let SCTP_ERR_STATE = -1;           // the association is shutting down or has ended
let SCTP_ERR_TOO_BIG = -2;         // above max_message_size
let SCTP_ERR_FULL = -3;            // no room now: try again once some is acknowledged
let SCTP_ERR_STREAM = -4;          // no such stream, or it is being reset
let SCTP_ERR_EMPTY = -5;           // SCTP carries no empty message

// Why an association ended (sctp_close_error).
let SCTP_END_NONE = 0;
let SCTP_END_SHUTDOWN = 1;         // the graceful shutdown, either side's
let SCTP_END_ABORTED = 2;          // we aborted it
let SCTP_END_PEER_ABORT = 3;       // the peer did
let SCTP_END_TIMEOUT = 4;          // retransmissions ran out
let SCTP_END_PROTOCOL = 5;         // the peer broke the protocol

// Capacities.
let SCTP_SEND_CAP = 1048576;       // bytes queued to send
let SCTP_MAX_OUT = 4096;           // chunks queued to send
let SCTP_RECV_CAP = 1048576;       // bytes received and held
let SCTP_MAX_IN = 2048;            // chunks received and held
let SCTP_RESERVE = 65536;          // kept for the chunk next in sequence
let SCTP_INDEX = 4096;             // the TSN index's buckets
let SCTP_MAX_RANGES = 64;          // TSN ranges held beyond the cumulative ack
let SCTP_MAX_DUPS = 16;            // duplicate TSNs reported in one SACK
let SCTP_MAX_RESETS = 32;          // streams in one reset request

let SCTP_COOKIE_LEN = 34;          // without its MAC

// Per stream (sflags).
let SCTP_SF_OUT_WANT = 1;          // our direction's reset asked for
let SCTP_SF_OUT_SENT = 2;          // its request in flight
let SCTP_SF_OUT_DONE = 4;          // the peer performed it
let SCTP_SF_IN_DONE = 8;           // the peer reset its direction, and we followed

// --- Configuration ------------------------------------------------------------

struct SctpConfig {
    local_port: i64 = SCTP_PORT,
    remote_port: i64 = SCTP_PORT,
    mtu: i64 = SCTP_DEFAULT_MTU,           // the largest packet
    max_message_size: i64 = 262144,
    max_receive_buffer: i64 = 983040,      // a_rwnd; at most SCTP_RECV_CAP - SCTP_RESERVE
    rto_initial: i64 = 1000000,
    rto_min: i64 = 1000000,
    rto_max: i64 = 60000000,
    max_init_retrans: i64 = 8,             // Max.Init.Retransmits
    max_retrans: i64 = 10,                 // Association.Max.Retrans; 0: never give up
    heartbeat_interval: i64 = 30000000,    // HB.interval; 0: no heartbeats
    cookie_life: i64 = 60000000,           // Valid.Cookie.Life
    sack_delay: i64 = 200000,
}

fn sctp_config() -> SctpConfig { SctpConfig { .. } }

// --- Records -----------------------------------------------------------------

// A DATA chunk queued or in flight. TSNs are given in the queue's order
// as chunks first go out, so the queue is in TSN order: those with one
// come first, consecutive.
struct SctpOut {
    tsn: i64,                  // -1 until first sent
    sid: u16, ssn: u16, ppid: u32,
    flags: u8,                 // B, E, U
    off: i64, len: i64,        // in sbuf
    msg: i64,                  // the message: its fragments share it
    born: i64,                 // when it was queued, for a timed message
    rel: i64, rel_value: i64,
    nsent: i64, sent_at: i64,
    acked: bool,               // by a gap block (kept until the cumulative ack)
    abandoned: bool,
    retx: bool,                // to be sent again
    fast: bool,                // by fast retransmit
    in_flight: bool,           // counted in flight
    misses: i64,               // miss indications (§7.2.4)
}

// A DATA chunk received and held: beyond a gap, part of a message not yet
// whole, waiting for an earlier message of its stream, or whole and not
// yet read (ready: the message's place in the order of delivery).
struct SctpIn {
    used: bool,
    tsn: i64, sid: u16, ssn: u16, ppid: u32, flags: u8,
    off: i64, len: i64,        // in rbuf
    ready: i64,                // 0 until deliverable
}

// A peer's reset request waiting for the data sent before it (its last TSN).
struct SctpPendingReset { seq: i64, last: i64, sids: u16[..32] }

// TSN ranges [s, e), sorted, apart.
struct SctpRanges { s: i64[64], e: i64[64], n: i64 }

struct SctpAssociation {
    cfg: SctpConfig,
    state: i64,
    done: bool,                            // it ended: nothing more goes out but what is due
    end: i64, reason: u8[..128],           // why (SCTP_END_*), and the peer's words if any
    now: i64,
    secret: u8[32],                        // the state cookie's MAC key
    my_vtag: u32, peer_vtag: u32,
    my_tsn0: i64,                          // our initial TSN
    out_streams: i64, in_streams: i64,     // as negotiated
    peer_fwd: bool,                        // the peer takes FORWARD TSN
    max_payload: i64,                      // user data in one DATA chunk
    // The handshake, and the control chunks waiting to go.
    send_init: bool,
    send_cookie_echo: bool, cookie: u8[..1024],
    send_init_ack: bool, ia_vtag: u32, ia_cookie: u8[..80], ia_unrec: u8[..512],
    send_cookie_ack: bool,
    send_abort: bool, abort_vtag: u32, abort_cause: u8[..160],
    send_shutdown: bool, send_shutdown_ack: bool, send_shutdown_complete: bool,
    err_out: u8[..512],                    // causes for an ERROR chunk
    hb_acks: u8[..1024],                   // HEARTBEAT ACK parameters to send
    send_hb: bool, hb_out: bool, hb_nonce: u32,
    send_fwd: bool,
    // Timers (0: off), the RTO and the error counter (§8.1).
    t1: i64, t1_count: i64, t2: i64, t3: i64, hb: i64, reconf_t: i64,
    rto: i64, srtt: i64, rttvar: i64, has_rtt: bool, rtt_tsn: i64,
    errors: i64,
    // Sending.
    next_tsn: i64, cum_ack: i64, ack_point: i64,
    cwnd: i64, ssthresh: i64, pba: i64, flight: i64, peer_rwnd: i64,
    in_fr: bool, fr_exit: i64, fast_burst: bool,
    out: SctpOut[4096], out_head: i64, out_n: i64, out_sent: i64,
    next_msg: i64, sbuf_head: i64,
    // Receiving.
    rcv_cum: i64, rcv: SctpRanges, dups: u32[..16],
    sack_now: bool, sack_at: i64, unacked: i64, adv_rwnd: i64,
    got_data: bool, got_gap: bool,
    rin: SctpIn[..2048], in_used: i64, held: i64, index: i32[4096],
    ready_next: i64, read_next: i64,
    // Stream resets (RFC 6525).
    reset_want: u16[..256],                // ours, waiting to be asked for
    reconf_seq: i64, reconf_out: bool, reconf_sids: u16[..32], reconf_last: i64,
    peer_reconf_next: i64,
    pend: SctpPendingReset[..8],           // the peer's requests answered "in progress"
    resp_seq: i64[..8], resp_result: i64[..8],
    in_resets: u16[..256],                 // the peer's resets, for sctp_take_reset
    // Counters.
    tx_packets: i64, rx_packets: i64, retransmits: i64, fast_retransmits: i64, t3_expiries: i64,
    fwd_sent: i64, abandoned: i64,
    // Per stream, by id.
    ssn_out: u16[65536], ssn_in: u16[65536], sflags: u8[65536],
    // The bytes queued to send (from sbuf_head on), and those held received.
    sbuf: u8[..1048576],
    rbuf: u8[..1048576],
}

// --- Bytes ----------------------------------------------------------------------

fn sctp_put_u16(out: u8[>..]&, v: i64) {
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}

fn sctp_put_u32(out: u8[>..]&, v: u32) {
    out.push((v >> 24) as! u8);
    out.push((v >> 16) as! u8);
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}

fn sctp_u16(b: const u8[:], at: i64) -> i64 { (b[at] as i64) << 8 | b[at + 1] }

fn sctp_u32(b: const u8[:], at: i64) -> u32 {
    (b[at] as u32) << 24 | (b[at + 1] as u32) << 16 | (b[at + 2] as u32) << 8 | b[at + 3]
}

fn sctp_pad4(n: i64) -> i64 { (n + 3) / 4 * 4 }

// A chunk's header (type, flags, the length to come): where it starts.
fn sctp_chunk_begin(out: u8[>..]&, t: u8, flags: u8) -> i64 {
    let at = out.len;
    out.push(t);
    out.push(flags);
    out.push(0);
    out.push(0);
    return at;
}

// A parameter's or an error cause's header.
fn sctp_param_begin(out: u8[>..]&, t: i64) -> i64 {
    let at = out.len;
    sctp_put_u16(out, t);
    sctp_put_u16(out, 0);
    return at;
}

// The length since at, then padding to four bytes, which it does not count.
fn sctp_close_tlv(out: u8[>..]&, at: i64) {
    let n = out.len - at;
    out[at + 2] = (n >> 8) as! u8;
    out[at + 3] = n as! u8;
    while out.len % 4 != 0 { out.push(0); }
}

// Serial number arithmetic (RFC 1982): the i64 nearest to near whose low
// 32 bits are x.
fn sctp_unwrap(x: u32, near: i64) -> i64 {
    let d = (x - (near as! u32)) as! i32;
    return near + d;
}

// a <= b, for stream sequence numbers.
fn sctp_ssn_le(a: u16, b: u16) -> bool { b - a < 0x8000 }

// --- CRC32c (RFC 9260 Appendix B) -------------------------------------------------

fn sctp_crc_table() -> u32[256] {
    var t: u32[256] = [0; 256];
    for i in 256 {
        var c = i as! u32;
        for k in 8 { c = if c & 1 != 0 { (c >> 1) ^ 0x82f63b78 } else { c >> 1 }; }
        t[i] = c;
    }
    return t;
}

let SCTP_CRC: u32[256] = sctp_crc_table();

fn sctp_crc_update(crc: u32, b: const u8[:]) -> u32 {
    var c = crc;
    for x in b { c = SCTP_CRC[(c ^ x) & 0xff] ^ (c >> 8); }
    return c;
}

// The CRC32c of b: Castagnoli's polynomial, reflected, all ones in and out.
fn sctp_crc32c(b: const u8[:]) -> u32 { sctp_crc_update(0xffffffff, b) ^ 0xffffffff }

// A packet's checksum: over all of it, with the checksum field as zero.
fn sctp_packet_crc(p: const u8[:]) -> u32 {
    let zero: u8[4] = [0; 4];
    var c = sctp_crc_update(0xffffffff, p[..8]);
    c = sctp_crc_update(c, zero);
    c = sctp_crc_update(c, p[12..]);
    return c ^ 0xffffffff;
}

// The checksum goes into bytes 8 to 11 least significant byte first, as
// the CRC register is reflected (Appendix B).
fn sctp_seal(p: u8[>..]&) {
    let c = sctp_packet_crc(p);
    p[8] = c as! u8;
    p[9] = (c >> 8) as! u8;
    p[10] = (c >> 16) as! u8;
    p[11] = (c >> 24) as! u8;
}

fn sctp_checksum_ok(p: const u8[:]) -> bool {
    let got: u32 = p[8] | (p[9] as u32) << 8 | (p[10] as u32) << 16 | (p[11] as u32) << 24;
    return got == sctp_packet_crc(p);
}

// --- TSN ranges -----------------------------------------------------------------------

fn sctp_ranges() -> SctpRanges { SctpRanges { s: [0; 64], e: [0; 64], n: 0 } }

fn sctp_rg_remove_at(r: SctpRanges&, k: i64) {
    var i = k;
    while i + 1 < r.n { r.s[i] = r.s[i + 1]; r.e[i] = r.e[i + 1]; i++; }
    r.n--;
}

fn sctp_rg_insert_at(r: SctpRanges&, k: i64, a: i64, b: i64) {
    var i = r.n;
    while i > k { r.s[i] = r.s[i - 1]; r.e[i] = r.e[i - 1]; i--; }
    r.s[k] = a;
    r.e[k] = b;
    r.n++;
}

// Adds [a, b), merging; false (nothing changed) when it needs a slot and
// the list is full.
fn sctp_rg_add(r: SctpRanges&, a: i64, b: i64) -> bool {
    if a >= b { return true; }
    var k = 0;
    while k < r.n && r.e[k] < a { k++; }
    if k == r.n || r.s[k] > b {
        if r.n == SCTP_MAX_RANGES { return false; }
        sctp_rg_insert_at(r, k, a, b);
        return true;
    }
    r.s[k] = ::min(r.s[k], a);
    r.e[k] = ::max(r.e[k], b);
    while k + 1 < r.n && r.s[k + 1] <= r.e[k] {
        r.e[k] = ::max(r.e[k], r.e[k + 1]);
        sctp_rg_remove_at(r, k + 1);
    }
    return true;
}

fn sctp_rg_has(r: const SctpRanges&, x: i64) -> bool {
    for k in r.n { if x >= r.s[k] && x < r.e[k] { return true; } }
    return false;
}

// Drops everything below x.
fn sctp_rg_drop_below(r: SctpRanges&, x: i64) {
    while r.n > 0 && r.e[0] <= x { sctp_rg_remove_at(r, 0); }
    if r.n > 0 && r.s[0] < x { r.s[0] = x; }
}

// --- Setting up ------------------------------------------------------------------

fn sctp_random_u32() -> u32 {
    var b: u8[4] = [0; 4];
    assert(::random_bytes(b));
    return sctp_u32(b, 0);
}

fn sctp_new(cfg: SctpConfig, now: i64) -> SctpAssociation {
    let none = SctpOut { tsn: -1, sid: 0, ssn: 0, ppid: 0, flags: 0, off: 0, len: 0, msg: 0, born: 0, rel: 0, rel_value: 0,
                         nsent: 0, sent_at: 0, acked: false, abandoned: false, retx: false, fast: false, in_flight: false, misses: 0 };
    var a = SctpAssociation {
        cfg: cfg, state: SCTP_CLOSED, done: false, end: SCTP_END_NONE, reason: [], now: now, secret: [0; 32],
        my_vtag: 0, peer_vtag: 0, my_tsn0: 0, out_streams: 65535, in_streams: 65535, peer_fwd: false, max_payload: 0,
        send_init: false, send_cookie_echo: false, cookie: [],
        send_init_ack: false, ia_vtag: 0, ia_cookie: [], ia_unrec: [], send_cookie_ack: false,
        send_abort: false, abort_vtag: 0, abort_cause: [],
        send_shutdown: false, send_shutdown_ack: false, send_shutdown_complete: false,
        err_out: [], hb_acks: [], send_hb: false, hb_out: false, hb_nonce: 0, send_fwd: false,
        t1: 0, t1_count: 0, t2: 0, t3: 0, hb: 0, reconf_t: 0,
        rto: cfg.rto_initial, srtt: 0, rttvar: 0, has_rtt: false, rtt_tsn: 0, errors: 0,
        next_tsn: 0, cum_ack: 0, ack_point: 0,
        cwnd: 0, ssthresh: 0, pba: 0, flight: 0, peer_rwnd: 0, in_fr: false, fr_exit: 0, fast_burst: false,
        out: [none; 4096], out_head: 0, out_n: 0, out_sent: 0, next_msg: 1, sbuf_head: 0,
        rcv_cum: 0, rcv: sctp_ranges(), dups: [], sack_now: false, sack_at: 0, unacked: 0, adv_rwnd: 0,
        got_data: false, got_gap: false,
        rin: [], in_used: 0, held: 0, index: [0; 4096], ready_next: 1, read_next: 1,
        reset_want: [], reconf_seq: 0, reconf_out: false, reconf_sids: [], reconf_last: 0,
        peer_reconf_next: 0, pend: [],
        resp_seq: [], resp_result: [], in_resets: [],
        tx_packets: 0, rx_packets: 0, retransmits: 0, fast_retransmits: 0, t3_expiries: 0, fwd_sent: 0, abandoned: 0,
        ssn_out: [0; 65536], ssn_in: [0; 65536], sflags: [0; 65536],
        sbuf: [], rbuf: [],
    };
    assert(::random_bytes(a.secret));
    // A tag is never 0, which marks an INIT.
    while a.my_vtag == 0 { a.my_vtag = sctp_random_u32(); }
    a.my_tsn0 = sctp_random_u32();
    a.next_tsn = a.my_tsn0;
    a.cum_ack = a.my_tsn0 - 1;
    a.ack_point = a.cum_ack;
    a.rtt_tsn = a.my_tsn0;
    a.reconf_seq = a.my_tsn0;
    a.cfg.mtu = ::max(a.cfg.mtu, 256);
    a.cfg.max_receive_buffer = ::max(::min(a.cfg.max_receive_buffer, SCTP_RECV_CAP - SCTP_RESERVE), 1500);
    a.cfg.max_message_size = ::max(::min(a.cfg.max_message_size, ::min(SCTP_SEND_CAP, a.cfg.max_receive_buffer)), 1);
    // Whole words, so a padded chunk still fits.
    a.max_payload = (a.cfg.mtu - SCTP_COMMON_HEADER - SCTP_DATA_HEADER) / 4 * 4;
    a.cwnd = ::min(4 * a.cfg.mtu, ::max(2 * a.cfg.mtu, 4380));
    a.adv_rwnd = a.cfg.max_receive_buffer;
    return a;
}

// An association that starts the handshake: its INIT is the first packet
// sctp_poll gives. In WebRTC both peers start one (pion does on both
// sides), and the INITs crossing are handled.
fn sctp_client(cfg: SctpConfig, now: i64) -> SctpAssociation {
    var a = sctp_new(cfg, now);
    a.state = SCTP_COOKIE_WAIT;
    a.send_init = true;
    a.t1 = now + a.rto;
    return a;
}

// An association that waits for the peer's INIT.
fn sctp_server(cfg: SctpConfig, now: i64) -> SctpAssociation { sctp_new(cfg, now) }

// --- State the application reads -----------------------------------------------------

fn sctp_established(a: const SctpAssociation&) -> bool { a.state == SCTP_ESTABLISHED && !a.done }

// The association has ended (sctp_close_error says how).
fn sctp_closed(a: const SctpAssociation&) -> bool { a.done }

fn sctp_close_error(a: const SctpAssociation&) -> i64, const u8[:] { return a.end, a.reason[..]; }

fn sctp_state_name(a: const SctpAssociation&) -> const u8[:] {
    if a.done { return "closed"; }
    match a.state {
        SCTP_CLOSED => "listening",
        SCTP_COOKIE_WAIT => "cookie-wait",
        SCTP_COOKIE_ECHOED => "cookie-echoed",
        SCTP_ESTABLISHED => "established",
        SCTP_SHUTDOWN_PENDING => "shutdown-pending",
        SCTP_SHUTDOWN_SENT => "shutdown-sent",
        SCTP_SHUTDOWN_RECEIVED => "shutdown-received",
        SCTP_SHUTDOWN_ACK_SENT => "shutdown-ack-sent",
        _ => "?",
    }
}

// Bytes written to a stream and neither acknowledged nor abandoned yet: a
// data channel's bufferedAmount.
fn sctp_buffered_amount(a: const SctpAssociation&, sid: i64) -> i64 {
    var n: i64 = 0;
    for i in a.out_n {
        let k = (a.out_head + i) % SCTP_MAX_OUT;
        if a.out[k].sid == sid && !a.out[k].acked && !a.out[k].abandoned { n += a.out[k].len; }
    }
    return n;
}

// The bytes of every stream queued and not yet freed by an acknowledgement.
fn sctp_buffered_total(a: const SctpAssociation&) -> i64 { a.sbuf.len - a.sbuf_head }

fn sctp_set_reason(a: SctpAssociation&, r: const u8[:]) {
    a.reason.clear();
    a.reason.append(r[..::min(r.len, 128)]);
}

// The end: nothing more is sent but what is already due (an ABORT, a
// SHUTDOWN COMPLETE).
fn sctp_finish(a: SctpAssociation&, end: i64, reason: const u8[:]) {
    if a.done { return; }
    a.done = true;
    a.state = SCTP_CLOSED;
    a.end = end;
    sctp_set_reason(a, reason);
    a.t1 = 0;
    a.t2 = 0;
    a.t3 = 0;
    a.hb = 0;
    a.reconf_t = 0;
    a.sack_at = 0;
}

// --- The state cookie (§5.1.3) ------------------------------------------------------

// What the cookie keeps of an INIT, with our tag and TSN and the time,
// under an HMAC with the association's secret.
fn sctp_make_cookie(a: const SctpAssociation&, peer_vtag: u32, peer_tsn: u32, peer_rwnd: u32, peer_os: i64, peer_mis: i64,
                    peer_fwd: bool, now: i64) -> u8[>..] {
    var c: u8[>..] = [];
    c.push(1);
    sctp_put_u32(c, a.my_vtag);
    sctp_put_u32(c, peer_vtag);
    sctp_put_u32(c, a.my_tsn0 as! u32);
    sctp_put_u32(c, peer_tsn);
    sctp_put_u32(c, peer_rwnd);
    sctp_put_u16(c, peer_os);
    sctp_put_u16(c, peer_mis);
    c.push(if peer_fwd { 1 } else { 0 });
    sctp_put_u32(c, (now >> 32) as! u32);
    sctp_put_u32(c, now as! u32);
    let mac = bignum::hmac_sha256_32(a.secret, c);
    c.append(mac);
    return c;
}

struct SctpCookie { peer_vtag: u32, peer_tsn: u32, peer_rwnd: u32, peer_os: i64, peer_mis: i64, peer_fwd: bool, made: i64 }

// The cookie's contents, and 0 when it is ours and fresh, -1 when it is
// not ours (or not this association's), else how stale it is (µs).
fn sctp_open_cookie(a: const SctpAssociation&, c: const u8[:], now: i64) -> SctpCookie, i64 {
    var k = SctpCookie { peer_vtag: 0, peer_tsn: 0, peer_rwnd: 0, peer_os: 0, peer_mis: 0, peer_fwd: false, made: 0 };
    if c.len != SCTP_COOKIE_LEN + 32 || c[0] != 1 { return k, -1; }
    let mac = bignum::hmac_sha256_32(a.secret, c[..SCTP_COOKIE_LEN]);
    var diff: u8 = 0;
    for i in 32 { diff |= mac[i] ^ c[SCTP_COOKIE_LEN + i]; }
    if diff != 0 || sctp_u32(c, 1) != a.my_vtag || sctp_u32(c, 9) != a.my_tsn0 as! u32 { return k, -1; }
    k.peer_vtag = sctp_u32(c, 5);
    k.peer_tsn = sctp_u32(c, 13);
    k.peer_rwnd = sctp_u32(c, 17);
    k.peer_os = sctp_u16(c, 21);
    k.peer_mis = sctp_u16(c, 23);
    k.peer_fwd = c[25] == 1;
    k.made = ((sctp_u32(c, 26) as i64) << 32) | sctp_u32(c, 30);
    let age = now - k.made;
    if age > a.cfg.cookie_life { return k, age - a.cfg.cookie_life; }
    return k, 0;
}

// The peer's side, from its INIT ACK or a cookie.
fn sctp_take_peer(a: SctpAssociation&, vtag: u32, tsn: u32, rwnd: u32, os: i64, mis: i64, fwd: bool) {
    a.peer_vtag = vtag;
    a.rcv_cum = tsn as i64 - 1;
    a.rcv = sctp_ranges();
    a.peer_reconf_next = tsn;
    a.peer_rwnd = rwnd;
    a.ssthresh = rwnd;
    a.out_streams = ::min(65535, mis);
    a.in_streams = ::min(65535, os);
    a.peer_fwd = fwd;
}

fn sctp_establish(a: SctpAssociation&) {
    a.state = SCTP_ESTABLISHED;
    a.t1 = 0;
    a.t1_count = 0;
    a.send_init = false;
    a.send_cookie_echo = false;
    a.errors = 0;
    if a.cfg.heartbeat_interval > 0 { a.hb = a.now + a.rto + a.cfg.heartbeat_interval; }
}

// --- Receiving --------------------------------------------------------------------

// What an INIT or INIT ACK says.
struct SctpInitInfo {
    vtag: u32, rwnd: u32, os: i64, mis: i64, tsn: u32,
    fwd: bool,
    cookie_at: i64, cookie_len: i64,
}

// The chunk's body: its fixed part, then parameters. Those not known
// whose type asks to be reported go to unrec, as Unrecognized Parameter
// parameters for an INIT ACK.
fn sctp_parse_init(body: const u8[:], unrec: u8[>..]&) -> SctpInitInfo, bool {
    var info = SctpInitInfo { vtag: 0, rwnd: 0, os: 0, mis: 0, tsn: 0, fwd: false, cookie_at: 0, cookie_len: 0 };
    if body.len < 16 { return info, false; }
    info.vtag = sctp_u32(body, 0);
    info.rwnd = sctp_u32(body, 4);
    info.os = sctp_u16(body, 8);
    info.mis = sctp_u16(body, 10);
    info.tsn = sctp_u32(body, 12);
    var at = 16;
    while at + 4 <= body.len {
        let t = sctp_u16(body, at);
        let n = sctp_u16(body, at + 2);
        if n < 4 || at + n > body.len { return info, false; }
        if t == SCTP_PARAM_STATE_COOKIE {
            info.cookie_at = at + 4;
            info.cookie_len = n - 4;
        } else if t == SCTP_PARAM_SUPPORTED_EXTENSIONS {
            for i in at + 4..at + n { if body[i] == SCTP_CHUNK_FORWARD_TSN { info.fwd = true; } }
        } else if t == SCTP_PARAM_FORWARD_TSN_SUPPORTED {
            info.fwd = true;
        } else if t == 5 || t == 6 || t == 9 || t == 11 || t == 12 {
            // Addresses, the cookie preservative, a host name, the
            // supported address types: one path here, nothing to do.
        } else {
            // The top two bits of a type not known say whether to stop or
            // go on, and whether to report it (§3.2.1).
            if t & 0x4000 != 0 && unrec.len + n + 8 <= 512 {
                let p = sctp_param_begin(unrec, SCTP_PARAM_UNRECOGNIZED);
                unrec.append(body[at..at + n]);
                sctp_close_tlv(unrec, p);
            }
            if t & 0x8000 == 0 { break; }
        }
        at += sctp_pad4(n);
    }
    return info, true;
}

// A packet that arrived.
fn sctp_recv(a: SctpAssociation&, pkt: const u8[:], now: i64) {
    a.now = now;
    if pkt.len < SCTP_COMMON_HEADER + 4 || !sctp_checksum_ok(pkt) { return; }
    if sctp_u16(pkt, 0) != a.cfg.remote_port || sctp_u16(pkt, 2) != a.cfg.local_port { return; }
    a.rx_packets++;
    let vtag = sctp_u32(pkt, 4);
    let first = pkt[12];
    // An INIT comes with the tag 0, and alone (§8.5.1).
    if first == SCTP_CHUNK_INIT {
        let n = sctp_u16(pkt, 14);
        if vtag != 0 || n < 20 || SCTP_COMMON_HEADER + sctp_pad4(n) < pkt.len || SCTP_COMMON_HEADER + n > pkt.len { return; }
        sctp_on_init(a, pkt[SCTP_COMMON_HEADER + 4..SCTP_COMMON_HEADER + n]);
        return;
    }
    if a.done {
        // Our SHUTDOWN COMPLETE was lost: the peer's SHUTDOWN ACK again is
        // answered as an out-of-the-blue one is (§8.4 item 5).
        if first == SCTP_CHUNK_SHUTDOWN_ACK && vtag == a.my_vtag && a.end == SCTP_END_SHUTDOWN { a.send_shutdown_complete = true; }
        return;
    }
    // ABORT and SHUTDOWN COMPLETE may carry the peer's own tag, reflected.
    if (first == SCTP_CHUNK_ABORT || first == SCTP_CHUNK_SHUTDOWN_COMPLETE) && pkt[13] & SCTP_FLAG_T != 0 {
        if a.peer_vtag == 0 || vtag != a.peer_vtag { return; }
    } else if vtag != a.my_vtag {
        return;
    }
    a.got_data = false;
    a.got_gap = false;
    var immediate = false;
    var at = SCTP_COMMON_HEADER;
    while at + 4 <= pkt.len && !a.done {
        let t = pkt[at];
        let flags = pkt[at + 1];
        let n = sctp_u16(pkt, at + 2);
        if n < 4 || at + n > pkt.len { break; }
        let body = pkt[at + 4..at + n];
        if t == SCTP_CHUNK_DATA {
            if flags & SCTP_FLAG_I != 0 { immediate = true; }
            sctp_on_data(a, flags, body);
        } else if t == SCTP_CHUNK_SACK {
            sctp_on_sack(a, body);
        } else if t == SCTP_CHUNK_INIT_ACK {
            sctp_on_init_ack(a, body);
        } else if t == SCTP_CHUNK_COOKIE_ECHO {
            sctp_on_cookie_echo(a, body);
        } else if t == SCTP_CHUNK_COOKIE_ACK {
            if a.state == SCTP_COOKIE_ECHOED { sctp_establish(a); }
        } else if t == SCTP_CHUNK_HEARTBEAT {
            sctp_on_heartbeat(a, body);
        } else if t == SCTP_CHUNK_HEARTBEAT_ACK {
            sctp_on_heartbeat_ack(a, body);
        } else if t == SCTP_CHUNK_ABORT {
            sctp_on_abort(a, body);
        } else if t == SCTP_CHUNK_SHUTDOWN {
            sctp_on_shutdown(a, body);
        } else if t == SCTP_CHUNK_SHUTDOWN_ACK {
            if a.state == SCTP_SHUTDOWN_SENT || a.state == SCTP_SHUTDOWN_ACK_SENT {
                a.send_shutdown_complete = true;
                sctp_finish(a, SCTP_END_SHUTDOWN, "");
            }
        } else if t == SCTP_CHUNK_SHUTDOWN_COMPLETE {
            if a.state == SCTP_SHUTDOWN_ACK_SENT { sctp_finish(a, SCTP_END_SHUTDOWN, ""); }
        } else if t == SCTP_CHUNK_ERROR {
            // Noted, not acted on: a stale cookie is retried by T1-cookie.
        } else if t == SCTP_CHUNK_FORWARD_TSN {
            sctp_on_forward_tsn(a, body);
        } else if t == SCTP_CHUNK_RECONFIG {
            sctp_on_reconfig(a, body);
        } else {
            // A chunk type not known: its top two bits say whether to stop
            // or go on, and whether to report it (§3.2).
            if t & 0x40 != 0 && a.err_out.len + n + 8 <= 512 {
                var e: u8[>..] = [];
                let p = sctp_param_begin(e, SCTP_CAUSE_UNRECOGNIZED_CHUNK);
                e.append(pkt[at..at + n]);
                sctp_close_tlv(e, p);
                a.err_out.append(e);
            }
            if t & 0x80 == 0 { break; }
        }
        at += sctp_pad4(n);
    }
    if a.got_data && !a.done {
        // A SACK at once for a gap, a duplicate, or when asked; else at
        // every second packet, or after the delay (§6.2).
        a.unacked++;
        if a.got_gap || immediate || a.unacked >= 2 || a.state == SCTP_SHUTDOWN_SENT { a.sack_now = true; }
        else if a.sack_at == 0 { a.sack_at = ::max(now + a.cfg.sack_delay, 1); }
        // §9.2: in SHUTDOWN-SENT, each DATA is answered with a SHUTDOWN too.
        if a.state == SCTP_SHUTDOWN_SENT { a.send_shutdown = true; }
        if a.pend.len > 0 { sctp_try_pending_reset(a); }
    }
}

// --- The handshake (§5) ----------------------------------------------------------

fn sctp_on_init(a: SctpAssociation&, body: const u8[:]) {
    if a.done { return; }
    if a.state == SCTP_SHUTDOWN_ACK_SENT { a.send_shutdown_ack = true; return; }
    if a.state != SCTP_CLOSED && a.state != SCTP_COOKIE_WAIT && a.state != SCTP_COOKIE_ECHOED {
        // The peer's INIT again after its COOKIE ECHO made the association,
        // or a restart, which is not done here: ignored.
        return;
    }
    var unrec: u8[>..] = [];
    let info, ok = sctp_parse_init(body, unrec);
    if !ok { return; }
    if info.vtag == 0 || info.os == 0 || info.mis == 0 {
        // §3.3.2: an ABORT, with the tag the INIT gave.
        a.send_abort = true;
        a.abort_vtag = info.vtag;
        var e: u8[>..] = [];
        let p = sctp_param_begin(e, SCTP_CAUSE_INVALID_PARAM);
        sctp_close_tlv(e, p);
        a.abort_cause.clear();
        a.abort_cause.append(e);
        return;
    }
    // The INIT ACK carries our tag and initial TSN as they are, in
    // COOKIE-WAIT and COOKIE-ECHOED too (§5.2.1); what the INIT said goes
    // into the cookie, and nothing is kept until it comes back.
    let c = sctp_make_cookie(a, info.vtag, info.tsn, info.rwnd, info.os, info.mis, info.fwd, a.now);
    a.send_init_ack = true;
    a.ia_vtag = info.vtag;
    a.ia_cookie.clear();
    a.ia_cookie.append(c);
    a.ia_unrec.clear();
    a.ia_unrec.append(unrec[..::min(unrec.len, 512)]);
}

fn sctp_on_init_ack(a: SctpAssociation&, body: const u8[:]) {
    if a.state != SCTP_COOKIE_WAIT { return; }       // §5.2.3: discarded in other states
    var unrec: u8[>..] = [];
    let info, ok = sctp_parse_init(body, unrec);
    if !ok || info.cookie_len <= 0 || info.cookie_len > 1024 || info.vtag == 0 || info.os == 0 || info.mis == 0 { return; }
    sctp_take_peer(a, info.vtag, info.tsn, info.rwnd, info.os, info.mis, info.fwd);
    a.cookie.clear();
    a.cookie.append(body[info.cookie_at..info.cookie_at + info.cookie_len]);
    a.state = SCTP_COOKIE_ECHOED;
    a.send_cookie_echo = true;
    a.t1 = a.now + a.rto;
    a.t1_count = 0;
}

fn sctp_on_cookie_echo(a: SctpAssociation&, body: const u8[:]) {
    let k, stale = sctp_open_cookie(a, body, a.now);
    if stale < 0 { return; }
    let starting = a.state == SCTP_CLOSED || a.state == SCTP_COOKIE_WAIT || a.state == SCTP_COOKIE_ECHOED;
    if stale > 0 {
        if starting {
            var e: u8[>..] = [];
            let p = sctp_param_begin(e, SCTP_CAUSE_STALE_COOKIE);
            sctp_put_u32(e, ::min(stale, 0xffffffff) as! u32);
            sctp_close_tlv(e, p);
            if a.err_out.len + e.len <= 512 { a.err_out.append(e); }
            // The tag to answer with is the one in the cookie.
            if a.state == SCTP_CLOSED { a.peer_vtag = k.peer_vtag; }
        }
        return;
    }
    if starting {
        // A new association (§5.1 D), or the INITs crossed (§5.2.4 B): our
        // tag is in the cookie, the peer's side comes from it.
        sctp_take_peer(a, k.peer_vtag, k.peer_tsn, k.peer_rwnd, k.peer_os, k.peer_mis, k.peer_fwd);
        sctp_establish(a);
        a.send_cookie_ack = true;
        return;
    }
    // Both tags as they are: our COOKIE ACK was lost (§5.2.4 D).
    if k.peer_vtag == a.peer_vtag { a.send_cookie_ack = true; }
}

// --- Receiving DATA (§6.2) -----------------------------------------------------------

fn sctp_index_rebuild(a: SctpAssociation&) {
    for i in SCTP_INDEX { a.index[i] = 0; }
    for k in a.rin.len {
        if !a.rin[k].used { continue; }
        let h = a.rin[k].tsn % SCTP_INDEX;
        if a.index[h] == 0 { a.index[h] = (k + 1) as! i32; } else { a.index[h] = -1; }
    }
}

// The record holding tsn, or -1. A bucket holds its record's place + 1,
// 0 for none, -1 when two TSNs met in it (the records are then searched).
fn sctp_find_in(a: const SctpAssociation&, tsn: i64) -> i64 {
    let v = a.index[tsn % SCTP_INDEX];
    if v == 0 { return -1; }
    if v > 0 {
        let k = v as i64 - 1;
        if k < a.rin.len && a.rin[k].used && a.rin[k].tsn == tsn { return k; }
        return -1;
    }
    for k in a.rin.len { if a.rin[k].used && a.rin[k].tsn == tsn { return k; } }
    return -1;
}

fn sctp_free_in(a: SctpAssociation&, k: i64) {
    let h = a.rin[k].tsn % SCTP_INDEX;
    if a.index[h] == (k + 1) as! i32 { a.index[h] = 0; }
    a.rin[k].used = false;
    a.held -= a.rin[k].len;
    a.in_used--;
}

// The records and their bytes in the order they were taken, without the
// freed ones.
fn sctp_compact_in(a: SctpAssociation&) {
    var w: i64 = 0;
    var j: i64 = 0;
    for k in a.rin.len {
        if !a.rin[k].used { continue; }
        let off = a.rin[k].off;
        let n = a.rin[k].len;
        if off != w { a.rbuf[w..w + n].move_from(a.rbuf[off..off + n]); }
        if j != k { a.rin[j] = a.rin[k]; }
        a.rin[j].off = w;
        w += n;
        j++;
    }
    a.rbuf.resize(w);
    a.rin.resize(j);
    sctp_index_rebuild(a);
}

// Room for a chunk of n bytes. One beyond a gap leaves the reserve, so
// that the chunk next in sequence can always come in.
fn sctp_room_in(a: SctpAssociation&, n: i64, in_sequence: bool) -> bool {
    if a.in_used == 0 && a.rin.len > 0 {
        a.rin.clear();
        a.rbuf.clear();
        for i in SCTP_INDEX { a.index[i] = 0; }
    }
    let reserve_bytes = if in_sequence { 0 } else { SCTP_RESERVE };
    let reserve_recs = if in_sequence { 0 } else { 4 };
    if a.held + n + reserve_bytes > SCTP_RECV_CAP || a.in_used + 1 + reserve_recs > SCTP_MAX_IN { return false; }
    if a.rbuf.len + n > SCTP_RECV_CAP || a.rin.len == SCTP_MAX_IN { sctp_compact_in(a); }
    return true;
}

fn sctp_on_data(a: SctpAssociation&, flags: u8, body: const u8[:]) {
    if a.state != SCTP_ESTABLISHED && a.state != SCTP_SHUTDOWN_PENDING && a.state != SCTP_SHUTDOWN_SENT { return; }
    if body.len < 12 { return; }
    a.got_data = true;
    let tsn = sctp_unwrap(sctp_u32(body, 0), a.rcv_cum);
    let sid = sctp_u16(body, 4);
    let ssn = sctp_u16(body, 6) as! u16;
    let ppid = sctp_u32(body, 8);
    let data = body[12..];
    if data.len == 0 {
        // §6.2: a DATA chunk with no user data ends the association.
        sctp_abort_with(a, SCTP_CAUSE_NO_USER_DATA, "", SCTP_END_PROTOCOL);
        return;
    }
    if tsn <= a.rcv_cum || sctp_rg_has(a.rcv, tsn) {
        if a.dups.len < SCTP_MAX_DUPS { a.dups.push(tsn as! u32); }
        a.got_gap = true;
        return;
    }
    // Gap blocks reach 65535 past the cumulative ack.
    if tsn > a.rcv_cum + 65535 { return; }
    let in_sequence = tsn == a.rcv_cum + 1;
    if !in_sequence { a.got_gap = true; }
    if sid >= a.in_streams {
        // A stream the peer may not use: reported, the TSN acknowledged,
        // the data dropped.
        if !sctp_rg_add(a.rcv, tsn, tsn + 1) { return; }
        sctp_advance_cum(a);
        var e: u8[>..] = [];
        let p = sctp_param_begin(e, SCTP_CAUSE_INVALID_STREAM);
        sctp_put_u16(e, sid);
        sctp_put_u16(e, 0);
        sctp_close_tlv(e, p);
        if a.err_out.len + e.len <= 512 { a.err_out.append(e); }
        return;
    }
    // With the window shut, new data past the highest TSN received is
    // dropped (§6.2): a zero-window probe is answered, not taken.
    let highest = if a.rcv.n > 0 { a.rcv.e[a.rcv.n - 1] - 1 } else { a.rcv_cum };
    if a.held + data.len > a.cfg.max_receive_buffer && tsn > highest {
        a.got_gap = true;
        return;
    }
    if !sctp_room_in(a, data.len, in_sequence) { return; }
    if !sctp_rg_add(a.rcv, tsn, tsn + 1) { return; }
    let k = a.rin.len;
    a.rin.push(SctpIn { used: true, tsn: tsn, sid: sid as! u16, ssn: ssn, ppid: ppid, flags: flags & 7, off: a.rbuf.len,
                        len: data.len, ready: 0 });
    a.rbuf.append(data);
    a.in_used++;
    a.held += data.len;
    let h = tsn % SCTP_INDEX;
    if a.index[h] == 0 { a.index[h] = (k + 1) as! i32; } else { a.index[h] = -1; }
    sctp_advance_cum(a);
    sctp_try_deliver(a, k);
}

// The cumulative TSN moves over what is now contiguous with it.
fn sctp_advance_cum(a: SctpAssociation&) {
    if a.rcv.n > 0 && a.rcv.s[0] <= a.rcv_cum + 1 {
        a.rcv_cum = ::max(a.rcv_cum, a.rcv.e[0] - 1);
        sctp_rg_remove_at(a.rcv, 0);
    }
}

// Whether the message whose first fragment is record kb is all here:
// fragments at consecutive TSNs from a B to an E (§6.9), of one stream;
// and its bytes.
fn sctp_message_whole(a: const SctpAssociation&, kb: i64) -> bool, i64 {
    var t = a.rin[kb].tsn;
    var k = kb;
    var bytes: i64 = 0;
    loop {
        bytes += a.rin[k].len;
        if a.rin[k].flags & SCTP_FLAG_E != 0 { return true, bytes; }
        t++;
        k = sctp_find_in(a, t);
        if k < 0 || a.rin[k].flags & SCTP_FLAG_B != 0 || a.rin[k].sid != a.rin[kb].sid { return false, bytes; }
    }
    return false, bytes;
}

// The message from record kb on can be read, next after those before it;
// one larger than max_message_size is dropped instead.
fn sctp_make_ready(a: SctpAssociation&, kb: i64, bytes: i64) {
    var t = a.rin[kb].tsn;
    var k = kb;
    let drop = bytes > a.cfg.max_message_size;
    loop {
        let last = a.rin[k].flags & SCTP_FLAG_E != 0;
        if drop { sctp_free_in(a, k); } else { a.rin[k].ready = a.ready_next; }
        if last { break; }
        t++;
        k = sctp_find_in(a, t);
        if k < 0 { break; }
    }
    if !drop { a.ready_next++; }
}

// The first fragment of a stream's ordered message, not yet deliverable.
fn sctp_find_first(a: const SctpAssociation&, sid: u16, ssn: u16) -> i64 {
    for k in a.rin.len {
        let r = a.rin[k];
        if r.used && r.ready == 0 && r.sid == sid && r.ssn == ssn && r.flags & (SCTP_FLAG_B | SCTP_FLAG_U) == SCTP_FLAG_B { return k; }
    }
    return -1;
}

// An ordered stream's messages, in sequence, as far as they are whole.
fn sctp_deliver_stream(a: SctpAssociation&, sid: u16) {
    loop {
        let kb = sctp_find_first(a, sid, a.ssn_in[sid]);
        if kb < 0 { return; }
        let whole, bytes = sctp_message_whole(a, kb);
        if !whole { return; }
        sctp_make_ready(a, kb, bytes);
        a.ssn_in[sid]++;
    }
}

// Record k came in: its message, if now whole and in its turn, can be
// read, and so can the later messages of its stream that wait for it.
fn sctp_try_deliver(a: SctpAssociation&, k: i64) {
    var kb = k;
    var t = a.rin[k].tsn;
    while a.rin[kb].flags & SCTP_FLAG_B == 0 {
        t--;
        let j = sctp_find_in(a, t);
        if j < 0 || a.rin[j].sid != a.rin[k].sid || a.rin[j].ready != 0 { return; }
        kb = j;
    }
    let whole, bytes = sctp_message_whole(a, kb);
    if !whole { return; }
    if a.rin[kb].flags & SCTP_FLAG_U != 0 {
        sctp_make_ready(a, kb, bytes);
        return;
    }
    let sid = a.rin[kb].sid;
    if a.rin[kb].ssn != a.ssn_in[sid] { return; }
    sctp_make_ready(a, kb, bytes);
    a.ssn_in[sid]++;
    sctp_deliver_stream(a, sid);
}

// The receive window we can offer now.
fn sctp_rwnd(a: const SctpAssociation&) -> i64 { ::max(a.cfg.max_receive_buffer - a.held, 0) }

// The next message that can be read, appended to out: its stream and
// PPID; -1 for the stream when there is none.
fn sctp_read(a: SctpAssociation&, out: u8[>..]&) -> i64, u32 {
    if a.read_next == a.ready_next { return -1, 0; }
    var kb: i64 = -1;
    for k in a.rin.len {
        if a.rin[k].used && a.rin[k].ready == a.read_next && a.rin[k].flags & SCTP_FLAG_B != 0 { kb = k; break; }
    }
    a.read_next++;
    if kb < 0 { return -1, 0; }
    let sid = a.rin[kb].sid as i64;
    let ppid = a.rin[kb].ppid;
    var t = a.rin[kb].tsn;
    var k = kb;
    loop {
        out.append(a.rbuf[a.rin[k].off..a.rin[k].off + a.rin[k].len]);
        let last = a.rin[k].flags & SCTP_FLAG_E != 0;
        sctp_free_in(a, k);
        if last { break; }
        t++;
        k = sctp_find_in(a, t);
        if k < 0 { break; }
    }
    // A window that opened by a quarter or more is told at once (§6.2).
    if sctp_rwnd(a) - a.adv_rwnd >= a.cfg.max_receive_buffer / 4 && a.state >= SCTP_ESTABLISHED { a.sack_now = true; }
    return sid, ppid;
}

// Whether a message waits to be read.
fn sctp_readable(a: const SctpAssociation&) -> bool { a.read_next != a.ready_next }

// FORWARD TSN (RFC 3758 §3.6): the TSNs up to the new cumulative one count
// as received; what of them is held and can no longer be whole is
// dropped, and the streams listed skip past the sequence numbers given.
fn sctp_on_forward_tsn(a: SctpAssociation&, body: const u8[:]) {
    if a.state != SCTP_ESTABLISHED && a.state != SCTP_SHUTDOWN_PENDING && a.state != SCTP_SHUTDOWN_SENT { return; }
    if body.len < 4 { return; }
    a.got_data = true;
    a.sack_now = true;
    let nc = sctp_unwrap(sctp_u32(body, 0), a.rcv_cum);
    if nc <= a.rcv_cum { return; }
    a.rcv_cum = nc;
    sctp_rg_drop_below(a.rcv, nc + 1);
    sctp_advance_cum(a);
    // Unordered fragments at or below it make no message any more.
    for k in a.rin.len {
        if a.rin[k].used && a.rin[k].ready == 0 && a.rin[k].tsn <= nc && a.rin[k].flags & SCTP_FLAG_U != 0 { sctp_free_in(a, k); }
    }
    var at = 4;
    while at + 4 <= body.len {
        let sid = sctp_u16(body, at) as! u16;
        let ssn = sctp_u16(body, at + 2) as! u16;
        at += 4;
        // Each message up to ssn is read whole if it is, else skipped.
        while sctp_ssn_le(a.ssn_in[sid], ssn) {
            let kb = sctp_find_first(a, sid, a.ssn_in[sid]);
            if kb >= 0 {
                let whole, bytes = sctp_message_whole(a, kb);
                if whole { sctp_make_ready(a, kb, bytes); }
            }
            a.ssn_in[sid]++;
        }
        // What is left of the skipped ones.
        for k in a.rin.len {
            let r = a.rin[k];
            if r.used && r.ready == 0 && r.sid == sid && r.flags & SCTP_FLAG_U == 0 && r.tsn <= nc && sctp_ssn_le(r.ssn, ssn) {
                sctp_free_in(a, k);
            }
        }
        sctp_deliver_stream(a, sid);
    }
    if a.pend.len > 0 { sctp_try_pending_reset(a); }
}

// --- Acknowledgements (§6.2.1, §7) ------------------------------------------------------

fn sctp_out_at(a: const SctpAssociation&, i: i64) -> i64 { (a.out_head + i) % SCTP_MAX_OUT }

// An RTT measurement updates SRTT, RTTVAR and the RTO (§6.3.1).
fn sctp_update_rto(a: SctpAssociation&, r: i64) {
    let rtt = ::max(r, 1);
    if !a.has_rtt {
        a.srtt = rtt;
        a.rttvar = rtt / 2;
        a.has_rtt = true;
    } else {
        let d = if a.srtt > rtt { a.srtt - rtt } else { rtt - a.srtt };
        a.rttvar = (3 * a.rttvar + d) / 4;
        a.srtt = (7 * a.srtt + rtt) / 8;
    }
    a.rto = ::min(::max(a.srtt + ::max(4 * a.rttvar, 1000), a.cfg.rto_min), a.cfg.rto_max);
}

// The front of the send queue is acknowledged: its bytes are freed.
fn sctp_pop_out(a: SctpAssociation&) {
    let k = a.out_head;
    a.sbuf_head = a.out[k].off + a.out[k].len;
    a.out_head = (a.out_head + 1) % SCTP_MAX_OUT;
    a.out_n--;
    a.out_sent--;
    if a.out_n == 0 {
        a.sbuf.clear();
        a.sbuf_head = 0;
    }
}

// Abandons every fragment of message m (RFC 3758 §3.5): none of it goes
// again, and FORWARD TSN tells the peer to skip it.
fn sctp_abandon(a: SctpAssociation&, m: i64) {
    var newly = false;
    for i in a.out_n {
        let k = sctp_out_at(a, i);
        if a.out[k].msg != m || a.out[k].abandoned { continue; }
        a.out[k].abandoned = true;
        a.out[k].retx = false;
        newly = true;
        if a.out[k].in_flight {
            a.out[k].in_flight = false;
            a.flight -= a.out[k].len;
        }
    }
    if newly { a.abandoned++; }
}

// Whether a chunk's message is past its limit: its lifetime, or (before
// one more transmission) its retransmissions. Only with a peer that takes
// FORWARD TSN; otherwise everything is reliable.
fn sctp_expired(a: const SctpAssociation&, k: i64, now: i64) -> bool {
    if !a.peer_fwd { return false; }
    let e = a.out[k];
    if e.rel == SCTP_REL_TIMED { return now - e.born >= e.rel_value * 1000; }
    if e.rel == SCTP_REL_REXMIT { return e.nsent > e.rel_value; }
    return false;
}

// The Advanced.Peer.Ack.Point (RFC 3758 §3.5 C): moves over the abandoned
// chunks after the cumulative ack. A FORWARD TSN goes when it moved; one
// lost is sent again when T3-rtx runs out.
fn sctp_advance_ack_point(a: SctpAssociation&) {
    if a.ack_point < a.cum_ack { a.ack_point = a.cum_ack; }
    if !a.peer_fwd { return; }
    let before = a.ack_point;
    for i in a.out_sent {
        let k = sctp_out_at(a, i);
        if a.out[k].tsn <= a.ack_point { continue; }
        if a.out[k].tsn != a.ack_point + 1 || !a.out[k].abandoned { break; }
        a.ack_point = a.out[k].tsn;
    }
    if a.ack_point > before { a.send_fwd = true; }
}

fn sctp_outstanding(a: const SctpAssociation&) -> bool {
    for i in a.out_sent {
        let k = sctp_out_at(a, i);
        if !a.out[k].acked && !a.out[k].abandoned { return true; }
    }
    return false;
}

fn sctp_on_sack(a: SctpAssociation&, body: const u8[:]) {
    if a.state < SCTP_ESTABLISHED || body.len < 12 { return; }
    let ngap = sctp_u16(body, 8);
    let ndup = sctp_u16(body, 10);
    if 12 + 4 * ngap + 4 * ndup > body.len { return; }
    sctp_ack(a, sctp_u32(body, 0), sctp_u32(body, 4), body[12..12 + 4 * ngap]);
}

// A cumulative ack with the peer's window and gap blocks, from a SACK (or
// a SHUTDOWN, with no gaps).
fn sctp_ack(a: SctpAssociation&, cum32: u32, rwnd: i64, gaps: const u8[:]) {
    let now = a.now;
    let cum = sctp_unwrap(cum32, a.cum_ack);
    if cum < a.cum_ack { return; }                          // an old SACK
    if cum >= a.next_tsn {
        sctp_abort_with(a, SCTP_CAUSE_PROTOCOL_VIOLATION, "SACK of a TSN not sent", SCTP_END_PROTOCOL);
        return;
    }
    let flight_before = a.flight;
    let old_cum = a.cum_ack;
    var acked_bytes: i64 = 0;
    var htna: i64 = -1;                                     // the highest TSN newly acknowledged
    var rtt: i64 = -1;
    // The cumulative ack.
    while a.out_sent > 0 && a.out[a.out_head].tsn <= cum {
        let k = a.out_head;
        if !a.out[k].acked && !a.out[k].abandoned {
            acked_bytes += a.out[k].len;
            htna = ::max(htna, a.out[k].tsn);
            // Karn: only a chunk sent once, and once a round trip.
            if a.out[k].nsent == 1 && a.out[k].tsn >= a.rtt_tsn { rtt = now - a.out[k].sent_at; }
        }
        if a.out[k].in_flight { a.flight -= a.out[k].len; }
        sctp_pop_out(a);
    }
    a.cum_ack = cum;
    if a.ack_point < cum { a.ack_point = cum; }
    // The gap blocks: offsets from the cumulative ack, both ends in.
    if a.out_sent > 0 {
        let base = a.out[a.out_head].tsn;
        var g = 0;
        while g + 4 <= gaps.len {
            let s = cum + sctp_u16(gaps, g);
            let e = cum + sctp_u16(gaps, g + 2);
            g += 4;
            var t = ::max(s, base);
            while t <= e && t - base < a.out_sent {
                let k = sctp_out_at(a, t - base);
                if !a.out[k].acked && !a.out[k].abandoned {
                    a.out[k].acked = true;
                    a.out[k].retx = false;
                    acked_bytes += a.out[k].len;
                    htna = ::max(htna, t);
                    if a.out[k].nsent == 1 && t >= a.rtt_tsn { rtt = now - a.out[k].sent_at; }
                    if a.out[k].in_flight {
                        a.out[k].in_flight = false;
                        a.flight -= a.out[k].len;
                    }
                }
                t++;
            }
        }
    }
    if rtt >= 0 {
        sctp_update_rto(a, rtt);
        a.rtt_tsn = a.next_tsn;
    }
    // Miss indications for what lies below the highest TSN newly
    // acknowledged; at the third, a fast retransmit (§7.2.4).
    var any_fast = false;
    if htna > cum {
        for i in a.out_sent {
            let k = sctp_out_at(a, i);
            if a.out[k].tsn >= htna { break; }
            if a.out[k].acked || a.out[k].abandoned || a.out[k].retx || !a.out[k].in_flight { continue; }
            a.out[k].misses++;
            if a.out[k].misses == 3 {
                if sctp_expired(a, k, now) {
                    sctp_abandon(a, a.out[k].msg);
                    continue;
                }
                a.out[k].retx = true;
                a.out[k].fast = true;
                a.out[k].in_flight = false;
                a.flight -= a.out[k].len;
                any_fast = true;
            }
        }
    }
    if any_fast {
        a.fast_burst = true;
        if !a.in_fr {
            // Fast recovery, until all now outstanding is acknowledged.
            a.in_fr = true;
            a.fr_exit = a.next_tsn - 1;
            a.ssthresh = ::max(a.cwnd / 2, 4 * a.cfg.mtu);
            a.cwnd = a.ssthresh;
            a.pba = 0;
        }
    }
    // The congestion window grows on a new cumulative ack when it was in
    // use, not in fast recovery (§7.2.1, §7.2.2).
    if cum > old_cum && !a.in_fr {
        let busy = flight_before >= a.cwnd || a.out_sent < a.out_n;
        if a.cwnd <= a.ssthresh {
            if busy { a.cwnd += ::min(acked_bytes, a.cfg.mtu); }
        } else {
            a.pba += acked_bytes;
            if a.pba >= a.cwnd && busy {
                a.pba -= a.cwnd;
                a.cwnd += a.cfg.mtu;
            }
        }
    }
    if a.in_fr && cum >= a.fr_exit { a.in_fr = false; }
    // The error counter starts again on an acknowledgement, and on any
    // SACK of a shut window: probes the peer keeps answering count for
    // nothing (§6.1).
    if acked_bytes > 0 || rwnd == 0 { a.errors = 0; }
    a.peer_rwnd = ::max(rwnd - a.flight, 0);
    if a.flight == 0 { a.pba = 0; }
    // T3-rtx starts again when the earliest outstanding TSN is
    // acknowledged, and stops when nothing is outstanding (§6.3.2).
    if sctp_outstanding(a) {
        if cum > old_cum || a.t3 == 0 { a.t3 = now + a.rto; }
    } else {
        a.t3 = 0;
    }
    sctp_advance_ack_point(a);
    if a.ack_point > a.cum_ack && a.t3 == 0 { a.t3 = now + a.rto; }
    sctp_check_shutdown(a);
}

// --- Sending ----------------------------------------------------------------------

// Queues a message on stream sid: fragments of at most max_payload bytes,
// which go out as the windows allow. unordered sets the U bit; rel and
// rel_value make it partially reliable (SCTP_REL_*). SCTP_OK or an
// SCTP_ERR_*. Messages may be queued before the association is up.
fn sctp_send(a: SctpAssociation&, sid: i64, ppid: u32, data: const u8[:], unordered: bool, rel: i64, rel_value: i64,
             now: i64) -> i64 {
    if a.done || a.state >= SCTP_SHUTDOWN_PENDING { return SCTP_ERR_STATE; }
    if data.len == 0 { return SCTP_ERR_EMPTY; }
    if data.len > a.cfg.max_message_size { return SCTP_ERR_TOO_BIG; }
    if sid < 0 || sid >= 65535 || (a.state == SCTP_ESTABLISHED && sid >= a.out_streams) { return SCTP_ERR_STREAM; }
    if a.sflags[sid] & (SCTP_SF_OUT_WANT | SCTP_SF_OUT_SENT | SCTP_SF_OUT_DONE) != 0 { return SCTP_ERR_STREAM; }
    let frag = a.max_payload;
    let nfrag = (data.len + frag - 1) / frag;
    if a.out_n + nfrag > SCTP_MAX_OUT || sctp_buffered_total(a) + data.len > SCTP_SEND_CAP { return SCTP_ERR_FULL; }
    if a.sbuf.len + data.len > SCTP_SEND_CAP {
        // The queue's bytes move down over what was acknowledged.
        let live = a.sbuf.len - a.sbuf_head;
        a.sbuf[0..live].move_from(a.sbuf[a.sbuf_head..a.sbuf.len]);
        a.sbuf.resize(live);
        for i in a.out_n { a.out[sctp_out_at(a, i)].off -= a.sbuf_head; }
        a.sbuf_head = 0;
    }
    var ssn: u16 = 0;
    if !unordered {
        ssn = a.ssn_out[sid];
        a.ssn_out[sid]++;
    }
    let m = a.next_msg;
    a.next_msg++;
    var at = 0;
    for f in nfrag {
        let n = ::min(frag, data.len - at);
        var flags: u8 = 0;
        if f == 0 { flags |= SCTP_FLAG_B; }
        if f == nfrag - 1 { flags |= SCTP_FLAG_E; }
        if unordered { flags |= SCTP_FLAG_U; }
        let k = sctp_out_at(a, a.out_n);
        a.out[k] = SctpOut { tsn: -1, sid: sid as! u16, ssn: ssn, ppid: ppid, flags: flags, off: a.sbuf.len, len: n, msg: m,
                             born: now, rel: rel, rel_value: rel_value, nsent: 0, sent_at: 0, acked: false, abandoned: false,
                             retx: false, fast: false, in_flight: false, misses: 0 };
        a.sbuf.append(data[at..at + n]);
        a.out_n++;
        at += n;
    }
    return SCTP_OK;
}

fn sctp_put_data(a: const SctpAssociation&, p: u8[>..]&, k: i64) {
    let e = a.out[k];
    let c = sctp_chunk_begin(p, SCTP_CHUNK_DATA, e.flags);
    sctp_put_u32(p, e.tsn as! u32);
    sctp_put_u16(p, e.sid);
    sctp_put_u16(p, e.ssn);
    sctp_put_u32(p, e.ppid);
    p.append(a.sbuf[e.off..e.off + e.len]);
    sctp_close_tlv(p, c);
}

fn sctp_put_sack(a: SctpAssociation&, p: u8[>..]&) {
    let c = sctp_chunk_begin(p, SCTP_CHUNK_SACK, 0);
    let rwnd = sctp_rwnd(a);
    sctp_put_u32(p, a.rcv_cum as! u32);
    sctp_put_u32(p, rwnd as! u32);
    sctp_put_u16(p, a.rcv.n);
    sctp_put_u16(p, a.dups.len);
    for g in a.rcv.n {
        sctp_put_u16(p, a.rcv.s[g] - a.rcv_cum);
        sctp_put_u16(p, a.rcv.e[g] - 1 - a.rcv_cum);
    }
    for d in a.dups { sctp_put_u32(p, d); }
    sctp_close_tlv(p, c);
    a.dups.clear();
    a.sack_now = false;
    a.sack_at = 0;
    a.unacked = 0;
    a.adv_rwnd = rwnd;
}

fn sctp_put_init(a: const SctpAssociation&, p: u8[>..]&, t: u8) {
    let c = sctp_chunk_begin(p, t, 0);
    sctp_put_u32(p, a.my_vtag);
    sctp_put_u32(p, a.cfg.max_receive_buffer as! u32);
    sctp_put_u16(p, 65535);
    sctp_put_u16(p, 65535);
    sctp_put_u32(p, a.my_tsn0 as! u32);
    if t == SCTP_CHUNK_INIT_ACK {
        let q = sctp_param_begin(p, SCTP_PARAM_STATE_COOKIE);
        p.append(a.ia_cookie);
        sctp_close_tlv(p, q);
        p.append(a.ia_unrec);
    }
    let q = sctp_param_begin(p, SCTP_PARAM_SUPPORTED_EXTENSIONS);
    p.push(SCTP_CHUNK_RECONFIG);
    p.push(SCTP_CHUNK_FORWARD_TSN);
    sctp_close_tlv(p, q);
    // Last, as its length needs no padding.
    let r = sctp_param_begin(p, SCTP_PARAM_FORWARD_TSN_SUPPORTED);
    sctp_close_tlv(p, r);
    sctp_close_tlv(p, c);
}

fn sctp_header(a: const SctpAssociation&, p: u8[>..]&, vtag: u32) {
    sctp_put_u16(p, a.cfg.local_port);
    sctp_put_u16(p, a.cfg.remote_port);
    sctp_put_u32(p, vtag);
    sctp_put_u32(p, 0);
}

fn sctp_done_packet(a: SctpAssociation&, p: u8[>..]&) {
    sctp_seal(p);
    a.tx_packets++;
}

// The FORWARD TSN to the ack point, with the last sequence number skipped
// on each ordered stream.
fn sctp_put_forward_tsn(a: SctpAssociation&, p: u8[>..]&) {
    var sids: u16[..64] = [];
    var ssns: u16[..64] = [];
    for i in a.out_sent {
        let k = sctp_out_at(a, i);
        let e = a.out[k];
        if e.tsn > a.ack_point { break; }
        if !e.abandoned || e.flags & SCTP_FLAG_U != 0 { continue; }
        var j: i64 = -1;
        for x in sids.len { if sids[x] == e.sid { j = x; } }
        if j < 0 && sids.len < 64 { sids.push(e.sid); ssns.push(e.ssn); }
        else if j >= 0 && sctp_ssn_le(ssns[j], e.ssn) { ssns[j] = e.ssn; }
    }
    let c = sctp_chunk_begin(p, SCTP_CHUNK_FORWARD_TSN, 0);
    sctp_put_u32(p, a.ack_point as! u32);
    for x in sids.len {
        sctp_put_u16(p, sids[x]);
        sctp_put_u16(p, ssns[x]);
    }
    sctp_close_tlv(p, c);
    a.send_fwd = false;
    a.fwd_sent++;
}

// Chunks at the front of what is not yet sent, abandoned (their lifetime
// ran out waiting), take their TSNs now and go no further: FORWARD TSN
// covers them.
fn sctp_skip_abandoned(a: SctpAssociation&, now: i64) {
    while a.out_sent < a.out_n {
        let k = sctp_out_at(a, a.out_sent);
        if !a.out[k].abandoned && sctp_expired(a, k, now) { sctp_abandon(a, a.out[k].msg); }
        if !a.out[k].abandoned { break; }
        a.out[k].tsn = a.next_tsn;
        a.next_tsn++;
        a.out_sent++;
    }
    sctp_advance_ack_point(a);
}

// A RE-CONFIG chunk: a response owed, and a request for the streams asked
// for whose data all has TSNs (the last one given goes in it, RFC 6525
// §5.1.2), or the request in flight again. Whether one was put.
fn sctp_put_reconfig(a: SctpAssociation&, p: u8[>..]&) -> bool {
    if a.resp_seq.len == 0 && (a.reconf_out || a.reset_want.len == 0) && !(a.reconf_out && a.reconf_t == 0) { return false; }
    var put = false;
    let c = sctp_chunk_begin(p, SCTP_CHUNK_RECONFIG, 0);
    if a.resp_seq.len > 0 {
        let q = sctp_param_begin(p, SCTP_PARAM_RECONFIG_RESPONSE);
        sctp_put_u32(p, a.resp_seq[0] as! u32);
        sctp_put_u32(p, a.resp_result[0] as! u32);
        sctp_close_tlv(p, q);
        for i in a.resp_seq.len - 1 {
            a.resp_seq[i] = a.resp_seq[i + 1];
            a.resp_result[i] = a.resp_result[i + 1];
        }
        a.resp_seq.pop();
        a.resp_result.pop();
        put = true;
    }
    if !a.reconf_out && a.reset_want.len > 0 {
        a.reconf_sids.clear();
        var i = 0;
        while i < a.reset_want.len {
            let sid = a.reset_want[i];
            var unsent = false;
            for j in a.out_sent..a.out_n { if a.out[sctp_out_at(a, j)].sid == sid { unsent = true; } }
            if unsent || a.reconf_sids.len == SCTP_MAX_RESETS { i++; continue; }
            a.reconf_sids.push(sid);
            a.sflags[sid] = (a.sflags[sid] & ~SCTP_SF_OUT_WANT) | SCTP_SF_OUT_SENT;
            for j in i..a.reset_want.len - 1 { a.reset_want[j] = a.reset_want[j + 1]; }
            a.reset_want.pop();
        }
        if a.reconf_sids.len > 0 {
            a.reconf_out = true;
            a.reconf_last = a.next_tsn - 1;
            a.reconf_t = 0;
        }
    }
    if a.reconf_out && a.reconf_t == 0 {
        let q = sctp_param_begin(p, SCTP_PARAM_OUT_RESET);
        sctp_put_u32(p, a.reconf_seq as! u32);
        sctp_put_u32(p, (a.peer_reconf_next - 1) as! u32);
        sctp_put_u32(p, a.reconf_last as! u32);
        for s in a.reconf_sids { sctp_put_u16(p, s); }
        sctp_close_tlv(p, q);
        a.reconf_t = a.now + a.rto;
        put = true;
    }
    if put { sctp_close_tlv(p, c); } else { p.resize(c); }
    return put;
}

// The next packet to send, or an empty one when nothing is due.
fn sctp_poll(a: SctpAssociation&, now: i64) -> u8[>..] {
    a.now = now;
    var p: u8[>..] = [];
    // Packets with tags of their own, each alone: the INIT's (0), an INIT
    // ACK's (the INIT's), an ABORT's.
    if a.send_init {
        a.send_init = false;
        sctp_header(a, p, 0);
        sctp_put_init(a, p, SCTP_CHUNK_INIT);
        sctp_done_packet(a, p);
        return p;
    }
    if a.send_init_ack {
        a.send_init_ack = false;
        sctp_header(a, p, a.ia_vtag);
        sctp_put_init(a, p, SCTP_CHUNK_INIT_ACK);
        sctp_done_packet(a, p);
        return p;
    }
    if a.send_abort {
        a.send_abort = false;
        sctp_header(a, p, a.abort_vtag);
        let c = sctp_chunk_begin(p, SCTP_CHUNK_ABORT, 0);
        p.append(a.abort_cause);
        sctp_close_tlv(p, c);
        sctp_done_packet(a, p);
        return p;
    }
    if a.send_shutdown_complete {
        a.send_shutdown_complete = false;
        sctp_header(a, p, a.peer_vtag);
        let c = sctp_chunk_begin(p, SCTP_CHUNK_SHUTDOWN_COMPLETE, 0);
        sctp_close_tlv(p, c);
        sctp_done_packet(a, p);
        return p;
    }
    if a.done || a.state == SCTP_CLOSED || a.state == SCTP_COOKIE_WAIT {
        // A stale cookie's ERROR, before there is an association.
        if a.err_out.len > 0 && a.peer_vtag != 0 && !a.done {
            sctp_header(a, p, a.peer_vtag);
            let c = sctp_chunk_begin(p, SCTP_CHUNK_ERROR, 0);
            p.append(a.err_out);
            sctp_close_tlv(p, c);
            sctp_done_packet(a, p);
        }
        a.err_out.clear();
        return p;
    }
    sctp_header(a, p, a.peer_vtag);
    if a.state == SCTP_COOKIE_ECHOED {
        if a.send_cookie_echo {
            a.send_cookie_echo = false;
            let c = sctp_chunk_begin(p, SCTP_CHUNK_COOKIE_ECHO, 0);
            p.append(a.cookie);
            sctp_close_tlv(p, c);
            sctp_done_packet(a, p);
            return p;
        }
        p.clear();
        return p;
    }
    let mtu = a.cfg.mtu;
    if a.send_cookie_ack {
        a.send_cookie_ack = false;
        let c = sctp_chunk_begin(p, SCTP_CHUNK_COOKIE_ACK, 0);
        sctp_close_tlv(p, c);
    }
    let sending = a.state == SCTP_ESTABLISHED || a.state == SCTP_SHUTDOWN_PENDING || a.state == SCTP_SHUTDOWN_RECEIVED;
    if sending { sctp_skip_abandoned(a, now); }
    // A SACK when due, and a delayed one with anything else that goes.
    let data_due = sending && (a.out_sent < a.out_n || a.fast_burst || a.send_fwd);
    let sack_due = a.sack_now || (a.sack_at != 0 && (now >= a.sack_at || data_due));
    if sack_due && p.len + 16 + 4 * a.rcv.n + 4 * a.dups.len <= mtu { sctp_put_sack(a, p); }
    if a.send_shutdown && a.state == SCTP_SHUTDOWN_SENT {
        a.send_shutdown = false;
        let c = sctp_chunk_begin(p, SCTP_CHUNK_SHUTDOWN, 0);
        sctp_put_u32(p, a.rcv_cum as! u32);
        sctp_close_tlv(p, c);
    }
    if a.send_shutdown_ack && a.state == SCTP_SHUTDOWN_ACK_SENT {
        a.send_shutdown_ack = false;
        let c = sctp_chunk_begin(p, SCTP_CHUNK_SHUTDOWN_ACK, 0);
        sctp_close_tlv(p, c);
    }
    // HEARTBEAT ACKs, each with the parameter it answers.
    var h = 0;
    while h + 4 <= a.hb_acks.len {
        let n = sctp_u16(a.hb_acks, h + 2);
        if p.len + 4 + sctp_pad4(n) > mtu { break; }
        let c = sctp_chunk_begin(p, SCTP_CHUNK_HEARTBEAT_ACK, 0);
        p.append(a.hb_acks[h..h + n]);
        sctp_close_tlv(p, c);
        h += sctp_pad4(n);
    }
    if h > 0 {
        let rest = a.hb_acks.len - h;
        a.hb_acks[0..rest].move_from(a.hb_acks[h..a.hb_acks.len]);
        a.hb_acks.resize(rest);
    }
    if a.send_hb && p.len + 24 <= mtu {
        a.send_hb = false;
        let c = sctp_chunk_begin(p, SCTP_CHUNK_HEARTBEAT, 0);
        let q = sctp_param_begin(p, SCTP_PARAM_HEARTBEAT_INFO);
        sctp_put_u32(p, (now >> 32) as! u32);
        sctp_put_u32(p, now as! u32);
        sctp_put_u32(p, a.hb_nonce);
        sctp_close_tlv(p, q);
        sctp_close_tlv(p, c);
    }
    if a.err_out.len > 0 && p.len + 4 + a.err_out.len <= mtu {
        let c = sctp_chunk_begin(p, SCTP_CHUNK_ERROR, 0);
        p.append(a.err_out);
        sctp_close_tlv(p, c);
        a.err_out.clear();
    }
    if sending && p.len + 32 + 2 * SCTP_MAX_RESETS <= mtu { let r = sctp_put_reconfig(a, p); }
    if a.send_fwd && p.len + 8 + 4 * 64 <= mtu { sctp_put_forward_tsn(a, p); }
    // DATA: what is to go again first (§6.1), then new data, as the
    // congestion window and the peer's window allow. The first packet of
    // a fast retransmit goes whatever the window (§7.2.4).
    var sent_data = false;
    if sending {
        let burst = a.fast_burst;
        a.fast_burst = false;
        var any_retx = false;
        for i in a.out_sent {
            let k = sctp_out_at(a, i);
            if !a.out[k].retx || a.out[k].acked || a.out[k].abandoned { continue; }
            if burst && !a.out[k].fast { any_retx = true; continue; }
            if sctp_expired(a, k, now) {
                sctp_abandon(a, a.out[k].msg);
                sctp_advance_ack_point(a);
                continue;
            }
            if p.len + SCTP_DATA_HEADER + sctp_pad4(a.out[k].len) > mtu || (!burst && a.flight >= a.cwnd) {
                any_retx = true;
                break;
            }
            sctp_put_data(a, p, k);
            a.out[k].retx = false;
            a.out[k].fast = false;
            a.out[k].nsent++;
            a.out[k].sent_at = now;
            a.out[k].in_flight = true;
            a.out[k].misses = 0;
            a.flight += a.out[k].len;
            a.retransmits++;
            if burst { a.fast_retransmits++; }
            sent_data = true;
        }
        while !any_retx && a.out_sent < a.out_n {
            let k = sctp_out_at(a, a.out_sent);
            if !a.out[k].abandoned && sctp_expired(a, k, now) { sctp_abandon(a, a.out[k].msg); }
            if a.out[k].abandoned {
                a.out[k].tsn = a.next_tsn;
                a.next_tsn++;
                a.out_sent++;
                continue;
            }
            let n = a.out[k].len;
            if p.len + SCTP_DATA_HEADER + sctp_pad4(n) > mtu || a.flight >= a.cwnd { break; }
            // A zero window is probed with one chunk when nothing is in flight.
            if n > a.peer_rwnd && a.flight > 0 { break; }
            a.out[k].tsn = a.next_tsn;
            a.next_tsn++;
            a.out_sent++;
            sctp_put_data(a, p, k);
            a.out[k].nsent = 1;
            a.out[k].sent_at = now;
            a.out[k].in_flight = true;
            a.flight += n;
            a.peer_rwnd = ::max(a.peer_rwnd - n, 0);
            sent_data = true;
        }
    }
    if (sent_data || a.ack_point > a.cum_ack) && a.t3 == 0 { a.t3 = now + a.rto; }
    if p.len == SCTP_COMMON_HEADER {
        p.clear();
        return p;
    }
    sctp_done_packet(a, p);
    return p;
}

// --- Heartbeats (§8.3) ----------------------------------------------------------------

fn sctp_on_heartbeat(a: SctpAssociation&, body: const u8[:]) {
    if a.state < SCTP_ESTABLISHED || body.len < 4 { return; }
    let n = sctp_u16(body, 2);
    if n < 4 || n > body.len || a.hb_acks.len + sctp_pad4(n) > 1024 { return; }
    var q: u8[>..] = [];
    q.append(body[..n]);
    while q.len % 4 != 0 { q.push(0); }
    a.hb_acks.append(q);
}

fn sctp_on_heartbeat_ack(a: SctpAssociation&, body: const u8[:]) {
    if body.len < 16 || sctp_u16(body, 0) != SCTP_PARAM_HEARTBEAT_INFO || sctp_u16(body, 2) != 16 { return; }
    if !a.hb_out || sctp_u32(body, 12) != a.hb_nonce { return; }
    let sent = ((sctp_u32(body, 4) as i64) << 32) | sctp_u32(body, 8);
    a.hb_out = false;
    a.errors = 0;
    if sent <= a.now { sctp_update_rto(a, a.now - sent); }
}

// --- Ending ----------------------------------------------------------------------

// Sends an ABORT with a cause, and ends the association.
fn sctp_abort_with(a: SctpAssociation&, cause: i64, reason: const u8[:], end: i64) {
    if a.done { return; }
    a.send_abort = a.peer_vtag != 0;
    a.abort_vtag = a.peer_vtag;
    var e: u8[>..] = [];
    let p = sctp_param_begin(e, cause);
    e.append(reason[..::min(reason.len, 128)]);
    sctp_close_tlv(e, p);
    a.abort_cause.clear();
    a.abort_cause.append(e);
    sctp_finish(a, end, reason);
}

// Ends the association at once (§9.1): what is queued is dropped, and the
// peer is told with an ABORT carrying a User-Initiated Abort and reason.
fn sctp_abort(a: SctpAssociation&, reason: const u8[:]) { sctp_abort_with(a, SCTP_CAUSE_USER_ABORT, reason, SCTP_END_ABORTED); }

fn sctp_on_abort(a: SctpAssociation&, body: const u8[:]) {
    // The first cause: a user's abort's text, else its code.
    var why: u8[>..] = [];
    if body.len >= 4 {
        let c = sctp_u16(body, 0);
        let n = sctp_u16(body, 2);
        if c == SCTP_CAUSE_USER_ABORT && n >= 4 && n <= body.len { why.append(body[4..n]); }
        else { ::format(why, "cause ", c); }
    }
    sctp_finish(a, SCTP_END_PEER_ABORT, why);
}

// The graceful end (§9.2): what is queued is sent and acknowledged, then
// SHUTDOWN, SHUTDOWN ACK and SHUTDOWN COMPLETE. Nothing more can be sent.
fn sctp_shutdown(a: SctpAssociation&, now: i64) {
    a.now = now;
    if a.done { return; }
    if a.state != SCTP_ESTABLISHED {
        if a.state < SCTP_ESTABLISHED { sctp_finish(a, SCTP_END_SHUTDOWN, ""); }
        return;
    }
    a.state = SCTP_SHUTDOWN_PENDING;
    sctp_check_shutdown(a);
}

fn sctp_check_shutdown(a: SctpAssociation&) {
    if a.out_n != 0 { return; }
    if a.state == SCTP_SHUTDOWN_PENDING {
        a.state = SCTP_SHUTDOWN_SENT;
        a.send_shutdown = true;
        a.t2 = a.now + a.rto;
        a.t3 = 0;
        a.hb = 0;
    } else if a.state == SCTP_SHUTDOWN_RECEIVED {
        a.state = SCTP_SHUTDOWN_ACK_SENT;
        a.send_shutdown_ack = true;
        a.t2 = a.now + a.rto;
        a.t3 = 0;
        a.hb = 0;
    }
}

fn sctp_on_shutdown(a: SctpAssociation&, body: const u8[:]) {
    if body.len < 4 { return; }
    if a.state == SCTP_ESTABLISHED || a.state == SCTP_SHUTDOWN_PENDING || a.state == SCTP_SHUTDOWN_RECEIVED {
        // Its cumulative ack counts as a SACK's (§9.2).
        sctp_ack(a, sctp_u32(body, 0), a.peer_rwnd + a.flight, "");
        if a.done { return; }
        a.state = SCTP_SHUTDOWN_RECEIVED;
        a.sack_now = true;
        sctp_check_shutdown(a);
    } else if a.state == SCTP_SHUTDOWN_SENT {
        // Both sides shut down at once.
        a.state = SCTP_SHUTDOWN_ACK_SENT;
        a.send_shutdown_ack = true;
        a.t2 = a.now + a.rto;
    } else if a.state == SCTP_SHUTDOWN_ACK_SENT {
        a.send_shutdown_ack = true;          // ours was lost
    }
}

// --- Stream reset (RFC 6525) ---------------------------------------------------------

// Resets our direction of stream sid (to close a data channel): a request
// goes once the data already written on it has its TSNs, and nothing more
// can be sent on it. False when it is already being reset.
fn sctp_reset_stream(a: SctpAssociation&, sid: i64) -> bool {
    if sid < 0 || sid >= 65535 || a.done { return false; }
    if a.sflags[sid] & (SCTP_SF_OUT_WANT | SCTP_SF_OUT_SENT | SCTP_SF_OUT_DONE) != 0 { return false; }
    if a.reset_want.len == 256 { return false; }
    a.sflags[sid] |= SCTP_SF_OUT_WANT;
    a.reset_want.push(sid as! u16);
    return true;
}

// A stream whose direction the peer reset (our incoming one), or -1.
fn sctp_take_reset(a: SctpAssociation&) -> i64 {
    if a.in_resets.len == 0 { return -1; }
    let sid = a.in_resets[0] as i64;
    for i in a.in_resets.len - 1 { a.in_resets[i] = a.in_resets[i + 1]; }
    a.in_resets.pop();
    return sid;
}

// Whether both directions of sid have been reset.
fn sctp_stream_reset_done(a: const SctpAssociation&, sid: i64) -> bool {
    let f = a.sflags[sid];
    return f & SCTP_SF_OUT_DONE != 0 && f & SCTP_SF_IN_DONE != 0;
}

// Whether sid is free for a new channel: never reset, or reset both ways.
fn sctp_stream_usable(a: const SctpAssociation&, sid: i64) -> bool {
    a.sflags[sid] == 0 || sctp_stream_reset_done(a, sid)
}

// Whether our direction of sid is reset or being reset.
fn sctp_stream_closing(a: const SctpAssociation&, sid: i64) -> bool {
    a.sflags[sid] & (SCTP_SF_OUT_WANT | SCTP_SF_OUT_SENT | SCTP_SF_OUT_DONE) != 0
}

// Makes a stream whose reset is over usable again, for a new data channel
// on its id. False while our reset of it is still under way.
fn sctp_open_stream(a: SctpAssociation&, sid: i64) -> bool {
    if sid < 0 || sid >= 65535 { return false; }
    if a.sflags[sid] & (SCTP_SF_OUT_WANT | SCTP_SF_OUT_SENT) != 0 { return false; }
    a.sflags[sid] = 0;
    return true;
}

fn sctp_respond(a: SctpAssociation&, seq: i64, result: i64) {
    if a.resp_seq.len == 8 { return; }      // the peer asks again
    a.resp_seq.push(seq);
    a.resp_result.push(result);
}

// The peer's directions of sids are reset here: their sequence numbers
// start again, the application hears of it, and ours follow (RFC 8831
// §6.7).
fn sctp_perform_reset(a: SctpAssociation&, sids: const u16[:]) {
    for s in sids {
        a.ssn_in[s] = 0;
        a.sflags[s] |= SCTP_SF_IN_DONE;
        if a.in_resets.len < 256 { a.in_resets.push(s); }
        if a.sflags[s] & (SCTP_SF_OUT_WANT | SCTP_SF_OUT_SENT | SCTP_SF_OUT_DONE) == 0 {
            let r = sctp_reset_stream(a, s);
        }
        // Messages sent after the reset, at the new sequence numbers.
        sctp_deliver_stream(a, s);
    }
}

// Requests answered "in progress" are performed, in order, once
// everything up to their last TSNs has come.
fn sctp_try_pending_reset(a: SctpAssociation&) {
    while a.pend.len > 0 && a.rcv_cum >= a.pend[0].last {
        var sids: u16[..32] = [];
        sids.append(a.pend[0].sids);
        for i in a.pend.len - 1 { a.pend[i] = a.pend[i + 1]; }
        let x = a.pend.pop();
        sctp_perform_reset(a, sids);
    }
}

// What became of the peer's request seq, which came before: performed,
// or still in progress.
fn sctp_reset_result(a: const SctpAssociation&, seq: i64) -> i64 {
    for p in a.pend { if p.seq == seq { return SCTP_RESULT_IN_PROGRESS; } }
    return SCTP_RESULT_PERFORMED;
}

fn sctp_on_reconfig(a: SctpAssociation&, body: const u8[:]) {
    if a.state < SCTP_ESTABLISHED { return; }
    var at = 0;
    while at + 4 <= body.len {
        let t = sctp_u16(body, at);
        let n = sctp_u16(body, at + 2);
        if n < 4 || at + n > body.len { return; }
        let v = body[at + 4..at + n];
        if t == SCTP_PARAM_OUT_RESET && v.len >= 12 {
            let seq = sctp_unwrap(sctp_u32(v, 0), a.peer_reconf_next);
            let last = sctp_unwrap(sctp_u32(v, 8), a.rcv_cum);
            if seq == a.peer_reconf_next && (last <= a.rcv_cum || a.pend.len < 8) {
                a.peer_reconf_next++;
                var sids: u16[..32] = [];
                var i = 12;
                while i + 2 <= v.len && sids.len < 32 { sids.push(sctp_u16(v, i) as! u16); i += 2; }
                if last <= a.rcv_cum && a.pend.len == 0 {
                    sctp_perform_reset(a, sids);
                    sctp_respond(a, seq, SCTP_RESULT_PERFORMED);
                } else {
                    // Data sent before the reset is still to come (§5.2.2),
                    // or an earlier request waits for its own.
                    a.pend.push(SctpPendingReset { seq: seq, last: last, sids: sids });
                    sctp_respond(a, seq, SCTP_RESULT_IN_PROGRESS);
                }
            } else if seq < a.peer_reconf_next && seq >= a.peer_reconf_next - 16 {
                // A request again: its answer as it stands now.
                sctp_try_pending_reset(a);
                sctp_respond(a, seq, sctp_reset_result(a, seq));
            } else if seq >= a.peer_reconf_next && seq <= a.peer_reconf_next + 16 {
                // Too many waiting, or one ahead of a request lost on the
                // way (pion keeps several in flight, against §5.1.1): no
                // answer, and the peer sends it again with the others.
            } else {
                sctp_respond(a, seq, SCTP_RESULT_BAD_SEQ);
            }
        } else if t == SCTP_PARAM_RECONFIG_RESPONSE && v.len >= 8 {
            let seq = sctp_unwrap(sctp_u32(v, 0), a.reconf_seq);
            let result = sctp_u32(v, 4) as i64;
            if a.reconf_out && seq == a.reconf_seq {
                if result == SCTP_RESULT_IN_PROGRESS {
                    a.reconf_t = a.now + a.rto;      // asked again when it runs out
                } else {
                    for s in a.reconf_sids {
                        a.sflags[s] = (a.sflags[s] & ~SCTP_SF_OUT_SENT) | SCTP_SF_OUT_DONE;
                        a.ssn_out[s] = 0;
                    }
                    a.reconf_out = false;
                    a.reconf_sids.clear();
                    a.reconf_t = 0;
                    a.reconf_seq++;
                }
            }
        } else if t >= 14 && t <= 18 && v.len >= 4 {
            // An incoming reset, a TSN reset, streams added: not done here.
            let seq = sctp_unwrap(sctp_u32(v, 0), a.peer_reconf_next);
            if seq == a.peer_reconf_next { a.peer_reconf_next++; }
            sctp_respond(a, seq, SCTP_RESULT_DENIED);
        }
        at += sctp_pad4(n);
    }
}

// --- Timers ----------------------------------------------------------------------

fn sctp_earlier(t: i64, u: i64) -> i64 { if u != 0 && (t == 0 || u < t) { u } else { t } }

// When the association next wants sctp_on_timeout (0: never).
fn sctp_next_timeout(a: const SctpAssociation&) -> i64 {
    if a.done { return 0; }
    var t: i64 = 0;
    t = sctp_earlier(t, a.t1);
    t = sctp_earlier(t, a.t2);
    t = sctp_earlier(t, a.t3);
    t = sctp_earlier(t, a.hb);
    t = sctp_earlier(t, a.reconf_t);
    if !a.sack_now { t = sctp_earlier(t, a.sack_at); }
    return t;
}

// One more timeout counted: false, and the association ended, when they
// ran out.
fn sctp_count_error(a: SctpAssociation&) -> bool {
    a.errors++;
    if a.cfg.max_retrans > 0 && a.errors > a.cfg.max_retrans {
        sctp_finish(a, SCTP_END_TIMEOUT, "too many retransmissions");
        return false;
    }
    return true;
}

fn sctp_on_timeout(a: SctpAssociation&, now: i64) {
    a.now = now;
    if a.done { return; }
    if a.t1 != 0 && now >= a.t1 {
        // T1-init, T1-cookie: the INIT or the COOKIE ECHO again, the RTO
        // doubled.
        a.t1_count++;
        if a.t1_count > a.cfg.max_init_retrans {
            sctp_finish(a, SCTP_END_TIMEOUT, "no answer to INIT");
            return;
        }
        a.rto = ::min(2 * a.rto, a.cfg.rto_max);
        a.t1 = now + a.rto;
        if a.state == SCTP_COOKIE_WAIT { a.send_init = true; }
        else if a.state == SCTP_COOKIE_ECHOED { a.send_cookie_echo = true; }
    }
    if a.t2 != 0 && now >= a.t2 {
        // T2-shutdown: the SHUTDOWN or SHUTDOWN ACK again.
        if !sctp_count_error(a) { return; }
        a.rto = ::min(2 * a.rto, a.cfg.rto_max);
        a.t2 = now + a.rto;
        if a.state == SCTP_SHUTDOWN_SENT { a.send_shutdown = true; }
        else if a.state == SCTP_SHUTDOWN_ACK_SENT { a.send_shutdown_ack = true; }
    }
    if a.t3 != 0 && now >= a.t3 {
        // T3-rtx (§6.3.3): the window falls to one packet and all that is
        // outstanding goes again, the RTO doubled.
        a.t3 = 0;
        a.t3_expiries++;
        if !sctp_count_error(a) { return; }
        a.rto = ::min(2 * a.rto, a.cfg.rto_max);
        a.ssthresh = ::max(a.cwnd / 2, 4 * a.cfg.mtu);
        a.cwnd = a.cfg.mtu;
        a.pba = 0;
        a.in_fr = false;
        a.fast_burst = false;
        for i in a.out_sent {
            let k = sctp_out_at(a, i);
            if a.out[k].acked || a.out[k].abandoned || a.out[k].nsent == 0 { continue; }
            if sctp_expired(a, k, now) {
                sctp_abandon(a, a.out[k].msg);
                continue;
            }
            if a.out[k].in_flight {
                a.out[k].in_flight = false;
                a.flight -= a.out[k].len;
            }
            a.out[k].retx = true;
            a.out[k].fast = false;
        }
        sctp_advance_ack_point(a);
        if a.ack_point > a.cum_ack {
            a.send_fwd = true;
            a.t3 = now + a.rto;
        }
    }
    if a.hb != 0 && now >= a.hb {
        // An idle association is probed; a probe not answered counts as a
        // timeout.
        if a.hb_out && !sctp_count_error(a) { return; }
        a.hb = now + a.rto + a.cfg.heartbeat_interval;
        if a.flight == 0 && a.out_n == 0 {
            a.hb_nonce = sctp_random_u32();
            a.hb_out = true;
            a.send_hb = true;
        }
    }
    if a.reconf_t != 0 && now >= a.reconf_t { a.reconf_t = 0; }      // the request goes again
    if a.sack_at != 0 && now >= a.sack_at { a.sack_now = true; }
}
