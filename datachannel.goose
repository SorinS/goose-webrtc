// webrtc.datachannel: WebRTC data channels (RFC 8831) and their
// establishment protocol, DCEP (RFC 8832), on an SCTP association, after
// Go's pion/datachannel. A channel is an SCTP stream both ways, with the
// same id; the DTLS client opens even ids, the server odd ones. Opening
// one sends DATA_CHANNEL_OPEN (its type, priority, reliability, label,
// protocol) and the peer answers DATA_CHANNEL_ACK; a pre-negotiated
// channel (negotiated, with an id both sides agreed) sends neither. Until
// the ACK (or any message) comes back, what is sent on a channel goes
// ordered and reliable (§6). Closing resets the stream's outgoing
// direction, and the peer resets its own in turn (RFC 8831 §6.7).
//
// Like the association it sits on it is sans-IO, and does nothing on its
// own: pion's Dial and Accept are dc_open and the CHANNEL event of
// dc_read, between which the association's sctp_poll, sctp_recv and
// sctp_on_timeout carry the packets. dc_read takes the association's
// messages in order and gives the events: a message (its channel, whether
// it is text, its bytes), a channel the peer opened, one of ours
// acknowledged, a channel closed.
//
//   var dcs = webrtc::dc_new(true);                    // our DTLS role: client
//   let id = webrtc::dc_open(dcs, assoc, webrtc::dc_config("chat"), now);
//   webrtc::dc_send(dcs, assoc, id, "hello", true, now);
//   var buf: u8[>..] = [];
//   let ev, ch, is_string = webrtc::dc_read(dcs, assoc, buf);

namespace webrtc;

import std;
import sctp;

// DCEP message types (RFC 8832 §5).
let DCEP_OPEN = 0x03;
let DCEP_ACK = 0x02;

// Channel types: the low bits the reliability, 0x80 unordered.
let DC_RELIABLE = 0x00;
let DC_RELIABLE_UNORDERED = 0x80;
let DC_PARTIAL_RELIABLE_REXMIT = 0x01;
let DC_PARTIAL_RELIABLE_REXMIT_UNORDERED = 0x81;
let DC_PARTIAL_RELIABLE_TIMED = 0x02;
let DC_PARTIAL_RELIABLE_TIMED_UNORDERED = 0x82;

// A channel's states, as RTCDataChannelState.
let DC_CONNECTING = 0;
let DC_OPEN = 1;
let DC_CLOSING = 2;
let DC_CLOSED = 3;

// What dc_read gives.
let DC_EVENT_NONE = 0;
let DC_EVENT_MESSAGE = 1;      // a message on a channel
let DC_EVENT_CHANNEL = 2;      // the peer opened a channel (pion's Accept)
let DC_EVENT_OPEN = 3;         // the peer acknowledged one of ours
let DC_EVENT_CLOSE = 4;        // a channel is closed, both ways

// Errors (besides sctp_send's, which dc_send passes on).
let DC_ERR_NO_CHANNEL = -10;   // no such channel
let DC_ERR_CLOSED = -11;       // it is closing or closed
let DC_ERR_NO_ID = -12;        // no stream id free
let DC_ERR_IN_USE = -13;       // the id asked for is taken
let DC_ERR_TOO_MANY = -14;     // DC_MAX channels already

let DC_MAX = 256;

struct DataChannelConfig {
    label: u8[..512] = "",
    protocol: u8[..256] = "",
    channel_type: i64 = 0,         // DC_RELIABLE ...
    priority: i64 = 0,
    reliability: i64 = 0,          // retransmissions, or milliseconds, by the type
    negotiated: bool = false,      // set up by both sides, no DCEP
    id: i64 = -1,                  // -1: the next free one of our parity (not when negotiated)
}

fn dc_config(label: const u8[:]) -> DataChannelConfig {
    var c = DataChannelConfig { .. };
    c.label.append(label[..::min(label.len, 512)]);
    return c;
}

struct DataChannel {
    id: i64,
    label: u8[..512], protocol: u8[..256],
    channel_type: i64, priority: i64, reliability: i64,
    negotiated: bool,
    local: bool,                   // opened here
    state: i64,
    acked: bool,                   // the peer has it: its own settings apply
    messages_sent: i64, messages_received: i64, bytes_sent: i64, bytes_received: i64,
}

// The channels on one association.
struct DataChannels {
    dtls_client: bool,
    chans: DataChannel[..256],
}

fn dc_new(dtls_client: bool) -> DataChannels { DataChannels { dtls_client: dtls_client, chans: [] } }

// The channel's place in d.chans, or -1.
fn dc_find(d: const DataChannels&, id: i64) -> i64 {
    for k in d.chans.len { if d.chans[k].id == id { return k; } }
    return -1;
}

fn dc_state(d: const DataChannels&, id: i64) -> i64 {
    let k = dc_find(d, id);
    return if k < 0 { DC_CLOSED } else { d.chans[k].state };
}

fn dc_label(d: const DataChannels&, id: i64) -> const u8[:] {
    let k = dc_find(d, id);
    if k < 0 { return ""; }
    return d.chans[k].label[..];
}

fn dc_protocol(d: const DataChannels&, id: i64) -> const u8[:] {
    let k = dc_find(d, id);
    if k < 0 { return ""; }
    return d.chans[k].protocol[..];
}

// What is written on the channel and not yet acknowledged
// (bufferedAmount).
fn dc_buffered_amount(d: const DataChannels&, a: const SctpAssociation&, id: i64) -> i64 {
    if dc_find(d, id) < 0 { return 0; }
    return sctp_buffered_amount(a, id);
}

// Channels closed both ways leave the table, and their ids are free.
fn dc_sweep(d: DataChannels&, a: const SctpAssociation&) {
    var k = 0;
    while k < d.chans.len {
        if d.chans[k].state == DC_CLOSED && (sctp_stream_reset_done(a, d.chans[k].id) || a.done) {
            for j in k..d.chans.len - 1 { d.chans[j] = d.chans[j + 1]; }
            d.chans.pop();
        } else {
            k++;
        }
    }
}

fn dc_add(d: DataChannels&, a: SctpAssociation&, id: i64, cfg: const DataChannelConfig&, local: bool) -> i64 {
    if !sctp_open_stream(a, id) { return DC_ERR_IN_USE; }
    var ch = DataChannel { id: id, label: [], protocol: [], channel_type: cfg.channel_type, priority: cfg.priority,
                           reliability: cfg.reliability, negotiated: cfg.negotiated, local: local,
                           state: if cfg.negotiated || !local { DC_OPEN } else { DC_CONNECTING },
                           acked: cfg.negotiated || !local,
                           messages_sent: 0, messages_received: 0, bytes_sent: 0, bytes_received: 0 };
    ch.label.append(cfg.label);
    ch.protocol.append(cfg.protocol);
    d.chans.push(ch);
    return id;
}

// Opens a channel (pion's Dial): its id, or a DC_ERR_* or SCTP_ERR_*.
// Unless negotiated, a DATA_CHANNEL_OPEN goes on the association, and the
// channel is open once DC_EVENT_OPEN comes; it can be written to before.
fn dc_open(d: DataChannels&, a: SctpAssociation&, cfg: DataChannelConfig, now: i64) -> i64 {
    dc_sweep(d, a);
    if d.chans.len == DC_MAX { return DC_ERR_TOO_MANY; }
    var id = cfg.id;
    if id < 0 {
        if cfg.negotiated { return DC_ERR_NO_ID; }
        // The lowest free id of our parity (RFC 8832 §6).
        id = if d.dtls_client { 0 } else { 1 };
        while id < 65535 && (dc_find(d, id) >= 0 || !sctp_stream_usable(a, id)) { id += 2; }
        if id >= 65535 { return DC_ERR_NO_ID; }
    }
    if id >= 65535 { return DC_ERR_NO_ID; }
    if dc_find(d, id) >= 0 { return DC_ERR_IN_USE; }
    if !cfg.negotiated {
        var m: u8[>..] = [];
        m.push(DCEP_OPEN);
        m.push(cfg.channel_type as! u8);
        sctp_put_u16(m, cfg.priority);
        sctp_put_u32(m, cfg.reliability as! u32);
        sctp_put_u16(m, cfg.label.len);
        sctp_put_u16(m, cfg.protocol.len);
        m.append(cfg.label);
        m.append(cfg.protocol);
        if !sctp_open_stream(a, id) { return DC_ERR_IN_USE; }
        let r = sctp_send(a, id, SCTP_PPID_DCEP, m, false, SCTP_REL_RELIABLE, 0, now);
        if r != SCTP_OK { return r; }
    }
    return dc_add(d, a, id, cfg, true);
}

// Writes a message, text or binary, on a channel: SCTP_OK, or an error.
// An empty one goes as one byte with the "empty" PPID (RFC 8831 §6.6).
fn dc_send(d: DataChannels&, a: SctpAssociation&, id: i64, data: const u8[:], is_string: bool, now: i64) -> i64 {
    let k = dc_find(d, id);
    if k < 0 { return DC_ERR_NO_CHANNEL; }
    let ch .= d.chans[k];
    if ch.state != DC_OPEN && ch.state != DC_CONNECTING { return DC_ERR_CLOSED; }
    var ppid = if is_string { SCTP_PPID_STRING } else { SCTP_PPID_BINARY };
    if data.len == 0 { ppid = if is_string { SCTP_PPID_STRING_EMPTY } else { SCTP_PPID_BINARY_EMPTY }; }
    // Ordered and reliable until the peer has the channel.
    let unordered = ch.acked && ch.channel_type & 0x80 != 0;
    let rel = if ch.acked { ch.channel_type & 0x7f } else { SCTP_REL_RELIABLE };
    let zero: u8[1] = [0];
    let r = if data.len == 0 { sctp_send(a, id, ppid, zero, unordered, rel, ch.reliability, now) }
            else { sctp_send(a, id, ppid, data, unordered, rel, ch.reliability, now) };
    if r == SCTP_OK {
        ch.messages_sent++;
        ch.bytes_sent += data.len;
    }
    return r;
}

// Closes a channel: its outgoing stream is reset; DC_EVENT_CLOSE comes
// when the peer has reset its own.
fn dc_close(d: DataChannels&, a: SctpAssociation&, id: i64) {
    let k = dc_find(d, id);
    if k < 0 || d.chans[k].state >= DC_CLOSING { return; }
    d.chans[k].state = DC_CLOSING;
    let r = sctp_reset_stream(a, id);
}

// A DCEP message on stream sid: the event it makes, if any.
fn dc_dcep(d: DataChannels&, a: SctpAssociation&, sid: i64, m: const u8[:], now: i64) -> i64 {
    if m.len == 0 { return DC_EVENT_NONE; }
    let k = dc_find(d, sid);
    if m[0] == DCEP_ACK {
        if k < 0 || !d.chans[k].local || d.chans[k].acked { return DC_EVENT_NONE; }
        d.chans[k].acked = true;
        if d.chans[k].state == DC_CONNECTING { d.chans[k].state = DC_OPEN; }
        return DC_EVENT_OPEN;
    }
    if m[0] != DCEP_OPEN || m.len < 12 { return DC_EVENT_NONE; }
    let llen = sctp_u16(m, 8);
    let plen = sctp_u16(m, 10);
    if 12 + llen + plen > m.len || llen > 512 || plen > 256 { return DC_EVENT_NONE; }
    if k >= 0 {
        // A channel of that id lives here already (both sides opened it):
        // kept as it is.
        if d.chans[k].state != DC_CLOSED { return DC_EVENT_NONE; }
        for j in k..d.chans.len - 1 { d.chans[j] = d.chans[j + 1]; }
        d.chans.pop();
    }
    if d.chans.len == DC_MAX {
        let r = sctp_reset_stream(a, sid);
        return DC_EVENT_NONE;
    }
    var cfg = DataChannelConfig { .. };
    cfg.channel_type = m[1];
    cfg.priority = sctp_u16(m, 2);
    cfg.reliability = sctp_u32(m, 4);
    cfg.label.append(m[12..12 + llen]);
    cfg.protocol.append(m[12 + llen..12 + llen + plen]);
    if dc_add(d, a, sid, cfg, false) < 0 { return DC_EVENT_NONE; }
    let ack: u8[1] = [DCEP_ACK];
    let r = sctp_send(a, sid, SCTP_PPID_DCEP, ack, false, SCTP_REL_RELIABLE, 0, now);
    return DC_EVENT_CHANNEL;
}

// The next event (DC_EVENT_*), its channel, and for a message whether it
// is text; a message's bytes are appended to out. DC_EVENT_NONE when
// nothing is waiting. DCEP is handled here; a stream the peer reset
// closes its channel (after the messages sent before the reset), and the
// association's end closes them all.
fn dc_read(d: DataChannels&, a: SctpAssociation&, out: u8[>..]&) -> i64, i64, bool {
    loop {
        let mark = out.len;
        let sid, ppid = sctp_read(a, out);
        if sid < 0 { break; }
        if ppid == SCTP_PPID_DCEP {
            var m: u8[>..] = [];
            m.append(out[mark..]);
            out.resize(mark);
            let ev = dc_dcep(d, a, sid, m, a.now);
            if ev != DC_EVENT_NONE { return ev, sid, false; }
            continue;
        }
        let k = dc_find(d, sid);
        if k < 0 {
            out.resize(mark);           // a stream with no channel
            continue;
        }
        let ch .= d.chans[k];
        if ppid == SCTP_PPID_STRING_EMPTY || ppid == SCTP_PPID_BINARY_EMPTY { out.resize(mark); }
        // Any message from the peer says it has the channel (§6).
        if ch.local && !ch.acked {
            ch.acked = true;
            if ch.state == DC_CONNECTING { ch.state = DC_OPEN; }
        }
        ch.messages_received++;
        ch.bytes_received += out.len - mark;
        let is_string = ppid == SCTP_PPID_STRING || ppid == SCTP_PPID_STRING_EMPTY || ppid == SCTP_PPID_STRING_PARTIAL;
        return DC_EVENT_MESSAGE, sid, is_string;
    }
    loop {
        let sid = sctp_take_reset(a);
        if sid < 0 { break; }
        let k = dc_find(d, sid);
        if k < 0 || d.chans[k].state == DC_CLOSED { continue; }
        // The association resets our direction in turn, if we had not.
        d.chans[k].state = DC_CLOSED;
        return DC_EVENT_CLOSE, sid, false;
    }
    // The association ended: every channel with it.
    if a.done {
        for k in d.chans.len {
            if d.chans[k].state != DC_CLOSED {
                d.chans[k].state = DC_CLOSED;
                return DC_EVENT_CLOSE, d.chans[k].id, false;
            }
        }
    }
    return DC_EVENT_NONE, -1, false;
}
