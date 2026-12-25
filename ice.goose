// webrtc.ice: an ICE agent (RFC 8445), after Go's pion/ice, with trickle
// (RFC 8838) and consent freshness (RFC 7675). Like quic's Conn it is
// sans-IO: it takes the datagrams that arrive, with the local socket and
// the address they came from, and the time (ice_recv); it gives the
// datagrams to send, with the socket and the address (ice_poll); and it
// says when it next wants to be woken (ice_next_timeout, then
// ice_on_timeout). A driver at the end carries them over UDP. Times are
// microseconds; start the clock above 0, which ice_next_timeout gives
// for never.
//
//   var a = ice_new_agent(IceConfig { .. }, now);
//   ice_add_host(a, addr);                       // a socket's address: its base
//   ice_gather(a, now);                          // srflx from cfg.stun_servers
//   loop { let c, ok = ice_poll_candidate(a); if !ok { break; } signal(candidate_string(c)); }
//   ice_dial(a, remote_ufrag, remote_pwd, now);  // or ice_accept: controlled
//   ice_add_remote_candidate(a, c, now);         // as the peer's arrive
//   ... ice_recv / ice_poll / ice_on_timeout ...
//   let local, remote, ok = ice_selected_pair(a);
//
// What it does: a full agent in either role, one component (rtcp-mux,
// BUNDLE), UDP; host, server-reflexive and peer-reflexive candidates,
// their priorities and foundations; the checklist, its pairs frozen,
// waiting, in progress, succeeded and failed, checks paced by Ta,
// triggered checks; role conflicts (the tie-breaker, 487); regular
// nomination by the controlling agent (USE-CANDIDATE once a pair has
// succeeded); the selected pair kept alive by consent checks; the
// connection's state; ICE restart. What it does not: ICE-lite, aggressive
// nomination, TURN (relay candidates are parsed, never paired), TCP
// candidates, mDNS (.local) addresses, more than one component.
//
// A datagram that is not STUN, from a remote candidate, is the caller's:
// ice_recv says so and the caller hands it on (demux_kind tells DTLS from
// RTP, RFC 7983). It sends its own datagrams on the selected pair's route
// (ice_route).
//
// Times are microseconds. Names here start with ice_, Ice or ICE_, but
// for Candidate, candidate_string and demux_kind: the namespace is shared
// with the other layers.

namespace webrtc;

import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import net from "SorinS/goose-net@v0.9.8";
import net.ip;
import stun;

// Candidate types, and their type preferences (§5.1.2.2).
let ICE_HOST: i64 = 0;
let ICE_SRFLX: i64 = 1;
let ICE_PRFLX: i64 = 2;
let ICE_RELAY: i64 = 3;

// The connection's states, as pion's ConnectionState and the W3C's
// RTCIceConnectionState have them.
let ICE_NEW: i64 = 0;
let ICE_CHECKING: i64 = 1;
let ICE_CONNECTED: i64 = 2;
let ICE_COMPLETED: i64 = 3;
let ICE_FAILED: i64 = 4;
let ICE_DISCONNECTED: i64 = 5;
let ICE_CLOSED: i64 = 6;

// A candidate pair's states (§6.1.2.6).
let ICE_PAIR_FROZEN: i64 = 0;
let ICE_PAIR_WAITING: i64 = 1;
let ICE_PAIR_IN_PROGRESS: i64 = 2;
let ICE_PAIR_SUCCEEDED: i64 = 3;
let ICE_PAIR_FAILED: i64 = 4;

// What ice_recv made of a datagram.
let ICE_RECV_DROPPED: i64 = 0;   // not for anyone: malformed, unauthenticated, from a stranger
let ICE_RECV_STUN: i64 = 1;      // a STUN message the agent took
let ICE_RECV_DATA: i64 = 2;      // the caller's: not STUN, from a remote candidate

// What the first byte of a datagram says it is (RFC 7983 §7).
let DEMUX_UNKNOWN: i64 = 0;
let DEMUX_STUN: i64 = 1;         // 0-3
let DEMUX_ZRTP: i64 = 2;         // 16-19
let DEMUX_DTLS: i64 = 3;         // 20-63
let DEMUX_TURN: i64 = 4;         // 64-79, TURN channels
let DEMUX_RTP: i64 = 5;          // 128-191, RTP and RTCP

let ICE_MAX_BASES: i64 = 8;
let ICE_MAX_LOCALS: i64 = 16;
let ICE_MAX_REMOTES: i64 = 32;
let ICE_MAX_PAIRS: i64 = 128;
let ICE_MAX_TXS: i64 = 48;
let ICE_OUTBOX: i64 = 32;

// What a transaction is for.
let ICE_TX_CHECK: i64 = 0;
let ICE_TX_GATHER: i64 = 1;
let ICE_TX_CONSENT: i64 = 2;

// The tuning, as pion's AgentConfig has it where it has the same. Times
// in µs; a literal `IceConfig { .. }` has them all.
struct IceConfig {
    ufrag: u8[..256] = [],                  // ours; random when empty
    pwd: u8[..256] = [],
    stun_servers: net::AddrPort[..4] = [],  // for server-reflexive candidates
    tie_breaker: u64 = 0,                   // random when 0
    check_interval: i64 = 50000,            // Ta: one new check per this
    nomination_wait: i64 = 1000000,         // the controlling agent's wait for a better pair than the first valid one
    gather_timeout: i64 = 5000000,          // a STUN server not answering by then is given up
    consent_interval: i64 = 2000000,        // consent checks on the selected pair, ±20 %
    disconnected_timeout: i64 = 5000000,    // nothing heard on the selected pair: disconnected
    consent_timeout: i64 = 30000000,        // no consent this long: failed (RFC 7675 §5.1)
    failed_timeout: i64 = 25000000,         // checking this long with nothing selected: failed
}

// A candidate (§5.1), local or remote. A local one has its base (the
// socket, ice_add_host's number); a remote one has -1.
struct Candidate {
    foundation: u8[..32],
    component: i64,
    transport: u8[..8],                     // "udp"; others are parsed, never paired
    priority: u32,
    addr: net::AddrPort,
    typ: i64,
    related: net::AddrPort,                 // raddr and rport; kind 0 when there are none
    base: i64,
    generation: i64,
    ufrag: u8[..256],                       // the extension's, when the string had one
}

struct IceCandidatePair {
    local: i64,                             // the local candidate checks go from (a host one)
    remote: i64,
    valid_local: i64,                       // once it succeeded: the local candidate the peer saw (§7.2.5.3.2)
    priority: u64,
    state: i64,
    nominated: bool,
    nominate_on_success: bool,              // controlled: USE-CANDIDATE came before its check succeeded
    nominating: bool,                       // controlling: its next check carries USE-CANDIDATE
    tx: i64,                                // its latest check's transaction, -1
    rtt: i64,                               // the round trip of its latest successful check
}

struct IceTx {
    used: bool,
    kind: i64,
    pair: i64,                              // a check's or consent check's pair
    base: i64,
    server: i64,                            // a gathering request's STUN server
    to: net::AddrPort,
    use_candidate: bool,
    controlling: bool,                      // the role it was sent in
    cancelled: bool,                        // not sent again; a response still counts (§7.3.1.4)
    first_sent: i64,
    t: StunTransaction,
}

struct IceOut { base: i64, to: net::AddrPort, data: u8[..576] }

struct IceAgent {
    cfg: IceConfig,
    controlling: bool,
    started: bool,                          // ice_dial or ice_accept called
    tie_breaker: u64,
    ufrag: u8[..256], pwd: u8[..256],
    remote_ufrag: u8[..256], remote_pwd: u8[..256], has_remote: bool,
    bases: net::AddrPort[..8],
    locals: Candidate[..16],
    announced: i64,                         // locals ice_poll_candidate has given
    remotes: Candidate[..32],
    remote_done: bool,                      // the peer's end-of-candidates
    pairs: IceCandidatePair[..128],
    triggered: i64[..128],                  // pairs, first in first out (§6.1.4.1)
    txs: IceTx[48],
    gather_todo: i64[..32],                 // base * 4 + server, not yet asked
    gathering: i64,                         // 0 not started, 1 under way, 2 complete
    gather_started: i64,
    out: IceOut[32], out_r: i64, out_w: i64,
    state: i64,
    changes: i64,                           // state changes so far
    next_check: i64,                        // the next Ta tick
    check_start: i64,
    first_valid: i64,                       // when the first pair succeeded (0: not yet)
    selected: i64,                          // the selected pair, -1
    has_selected: bool,                     // a route, kept across a restart until a new pair is selected
    sel_local: Candidate, sel_remote: Candidate, sel_base: i64,
    last_recv: i64, last_consent: i64, next_consent: i64,
    prflx_seen: i64,
    rng: u64,
    now: i64,
}

// --- Small things ------------------------------------------------------------------

fn ice_no_addr_port() -> net::AddrPort { stun_no_addr_port() }

let ICE_NONE_ADDR: net::Addr = net::no_addr();

// An address as compared and kept: IPv4-mapped IPv6 as IPv4.
fn ice_norm(ap: const net::AddrPort&) -> net::AddrPort {
    var r = copy(ap);
    r.addr = net::unmap(ap.addr);
    return r;
}

fn ice_same(a: const net::AddrPort&, b: const net::AddrPort&) -> bool { stun_same_addr_port(a, b) }

fn ice_rand(a: IceAgent&) -> u64 {
    a.rng = a.rng ^ (a.rng << 13);
    a.rng = a.rng ^ (a.rng >> 7);
    a.rng = a.rng ^ (a.rng << 17);
    return a.rng;
}

fn ice_random_u64() -> u64 {
    var b: u8[8] = [0; 8];
    let ok = ::random_bytes(b);
    assert(ok);
    var v: u64 = 0;
    for x in b { v = v << 8 | x; }
    return v;
}

// n random ice-chars (RFC 8839 §5.4): letters, digits, '+' and '/'.
fn ice_random_string(n: i64) -> u8[..256] {
    let chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var b: u8[64] = [0; 64];
    let ok = ::random_bytes(b);
    assert(ok && n <= 64);
    var out: u8[..256] = [];
    for i in n { out.push(chars[b[i] & 63]); }
    return out;
}

// A random time in [0.8 d, 1.2 d] (RFC 7675 §5.1).
fn ice_jitter(a: IceAgent&, d: i64) -> i64 {
    let r = (ice_rand(a) >> 11) % 1000;
    return d * 8 / 10 + d * 4 / 10 * r as! i64 / 1000;
}

fn ice_type_name(t: i64) -> const u8[:] {
    if t == ICE_HOST { return "host"; }
    if t == ICE_SRFLX { return "srflx"; }
    if t == ICE_PRFLX { return "prflx"; }
    if t == ICE_RELAY { return "relay"; }
    return "unknown";
}

fn ice_state_name(s: i64) -> const u8[:] {
    if s == ICE_NEW { return "new"; }
    if s == ICE_CHECKING { return "checking"; }
    if s == ICE_CONNECTED { return "connected"; }
    if s == ICE_COMPLETED { return "completed"; }
    if s == ICE_FAILED { return "failed"; }
    if s == ICE_DISCONNECTED { return "disconnected"; }
    if s == ICE_CLOSED { return "closed"; }
    return "unknown";
}

fn ice_pair_state_name(s: i64) -> const u8[:] {
    if s == ICE_PAIR_FROZEN { return "frozen"; }
    if s == ICE_PAIR_WAITING { return "waiting"; }
    if s == ICE_PAIR_IN_PROGRESS { return "in-progress"; }
    if s == ICE_PAIR_SUCCEEDED { return "succeeded"; }
    return "failed";
}

// What a datagram is, by its first byte (RFC 7983 §7).
fn demux_kind(first_byte: u8) -> i64 {
    let b = first_byte;
    if b <= 3 { return DEMUX_STUN; }
    if b >= 16 && b <= 19 { return DEMUX_ZRTP; }
    if b >= 20 && b <= 63 { return DEMUX_DTLS; }
    if b >= 64 && b <= 79 { return DEMUX_TURN; }
    if b >= 128 && b <= 191 { return DEMUX_RTP; }
    return DEMUX_UNKNOWN;
}

// --- Candidates ----------------------------------------------------------------------

fn ice_type_preference(t: i64) -> i64 {
    if t == ICE_HOST { return 126; }
    if t == ICE_PRFLX { return 110; }
    if t == ICE_SRFLX { return 100; }
    return 0;
}

// A candidate's priority (§5.1.2.1): the type's preference, the local
// preference (which interface, 0-65535), the component.
fn ice_priority(t: i64, local_pref: i64, component: i64) -> u32 {
    return ((ice_type_preference(t) << 24) + (local_pref << 8) + (256 - component)) as! u32;
}

// A pair's priority (§6.1.2.3), G the controlling agent's candidate's,
// D the controlled agent's.
fn ice_pair_priority(g: u32, d: u32) -> u64 {
    let lo: u64 = if g < d { g } else { d };
    let hi: u64 = if g < d { d } else { g };
    return (lo << 32) + 2 * hi + (if g > d { 1 } else { 0 });
}

// A foundation (§5.1.1.3): the same for candidates of one type, base
// address and STUN server; here the CRC-32 of those, in decimal.
fn ice_foundation(t: i64, base: const net::Addr&, server: const net::Addr&) -> u8[..32] {
    var b: u8[>..] = [t as! u8];
    b.append(net::addr_bytes(base));
    b.append(net::addr_bytes(server));
    var f: u8[..32] = [];
    format(f, stun_crc32(b));
    return f;
}

fn ice_candidate() -> Candidate {
    Candidate { foundation: [], component: 1, transport: "udp", priority: 0, addr: ice_no_addr_port(), typ: ICE_HOST,
                related: ice_no_addr_port(), base: -1, generation: 0, ufrag: [] }
}

// The candidate-attribute form (RFC 8839 §5.1), as an SDP a=candidate
// line has it after "a=": "candidate:1 1 udp 2130706431 10.0.0.1 5000 typ
// host", with raddr and rport for a reflexive one, then the generation
// and ufrag extensions when set.
fn candidate_string(c: const Candidate&) -> u8[>..] {
    var out: u8[>..] = [];
    format(out, "candidate:", c.foundation, " ", c.component, " ", c.transport, " ", c.priority, " ", c.addr.addr, " ",
           c.addr.port, " typ ", ice_type_name(c.typ));
    if c.related.addr.kind != 0 { format(out, " raddr ", c.related.addr, " rport ", c.related.port); }
    if c.generation != 0 { format(out, " generation ", c.generation); }
    if c.ufrag.len > 0 { format(out, " ufrag ", c.ufrag); }
    return out;
}

fn format(out: u8[>..]&, c: const Candidate&) { out.append(candidate_string(c)); }

fn ice_is_ice_chars(s: const u8[:]) -> bool {
    for x in s {
        let ok = (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || (x >= '0' && x <= '9') || x == '+' || x == '/';
        if !ok { return false; }
    }
    return true;
}

fn ice_lower(s: const u8[:]) -> u8[..16] {
    var out: u8[..16] = [];
    for x in s {
        if out.len == out.cap { break; }
        out.push(if x >= 'A' && x <= 'Z' { x + 32 } else { x });
    }
    return out;
}

// A candidate from its attribute form, with or without "a=" and
// "candidate:" before it; extensions it does not know are skipped. False
// for anything malformed, and for an address that is not an IP address
// (an mDNS name: not resolved here).
fn ice_parse_candidate(s: const u8[:]) -> Candidate, bool {
    var c = ice_candidate();
    var t = trim(s);
    if starts_with(t, "a=") { t = t[2..]; }
    if starts_with(t, "candidate:") { t = t[10..]; }
    let w = words(t);
    if w.len < 8 || w[6] != "typ" { return c, false; }
    if w[0].len == 0 || w[0].len > 32 || !ice_is_ice_chars(w[0]) { return c, false; }
    c.foundation.append(w[0]);
    let comp, okc = parse_int(w[1]);
    if !okc || comp < 1 || comp > 256 { return c, false; }
    c.component = comp;
    let tr = ice_lower(w[2]);
    if tr.len == 0 || tr.len > 8 { return c, false; }
    c.transport.clear();
    c.transport.append(tr);
    let prio, okp = parse_uint(w[3]);
    if !okp || prio > 0xffffffff { return c, false; }
    c.priority = prio as! u32;
    let addr, oka = net::parse_addr(w[4]);
    let port = net::port_number(w[5]);
    if !oka || port < 0 { return c, false; }
    c.addr = net::AddrPort { addr: net::unmap(addr), port: port };
    let ty = w[7];
    if ty == "host" { c.typ = ICE_HOST; }
    else if ty == "srflx" { c.typ = ICE_SRFLX; }
    else if ty == "prflx" { c.typ = ICE_PRFLX; }
    else if ty == "relay" { c.typ = ICE_RELAY; }
    else { return c, false; }
    var k = 8;
    while k + 1 < w.len {
        let key = w[k];
        let val = w[k + 1];
        if key == "raddr" {
            let ra, okr = net::parse_addr(val);
            if !okr { return c, false; }
            c.related.addr = net::unmap(ra);
        } else if key == "rport" {
            let rp = net::port_number(val);
            if rp < 0 { return c, false; }
            c.related.port = rp;
        } else if key == "generation" {
            let g, okg = parse_int(val);
            if !okg { return c, false; }
            c.generation = g;
        } else if key == "ufrag" {
            if val.len > 256 { return c, false; }
            c.ufrag.append(val);
        }
        k += 2;
    }
    return c, true;
}

// --- The agent ---------------------------------------------------------------------

fn ice_pair() -> IceCandidatePair {
    IceCandidatePair { local: -1, remote: -1, valid_local: -1, priority: 0, state: ICE_PAIR_FROZEN, nominated: false,
                    nominate_on_success: false, nominating: false, tx: -1, rtt: 0 }
}

fn ice_no_tx() -> IceTx {
    var none: u8[>..] = [];
    stun_begin(none, STUN_BINDING_REQUEST, [0; 12]);
    IceTx { used: false, kind: 0, pair: -1, base: -1, server: -1, to: ice_no_addr_port(), use_candidate: false,
            controlling: false, cancelled: false, first_sent: 0, t: stun_transaction(none, 0) }
}

fn ice_no_out() -> IceOut { IceOut { base: -1, to: ice_no_addr_port(), data: [] } }

// An agent with cfg's settings; its credentials are cfg's or random (8
// and 24 ice-chars: RFC 8445 §5.3 wants at least 24 bits and 128 bits),
// its role controlled until ice_dial.
fn ice_new_agent(cfg: IceConfig, now: i64) -> IceAgent {
    var a = IceAgent {
        cfg: cfg, controlling: false, started: false, tie_breaker: cfg.tie_breaker,
        ufrag: [], pwd: [], remote_ufrag: [], remote_pwd: [], has_remote: false,
        bases: [], locals: [], announced: 0, remotes: [], remote_done: false, pairs: [], triggered: [],
        txs: [ice_no_tx(); 48], gather_todo: [], gathering: 0, gather_started: 0,
        out: [ice_no_out(); 32], out_r: 0, out_w: 0,
        state: ICE_NEW, changes: 0, next_check: 0, check_start: 0, first_valid: 0,
        selected: -1, has_selected: false, sel_local: ice_candidate(), sel_remote: ice_candidate(), sel_base: -1,
        last_recv: 0, last_consent: 0, next_consent: 0, prflx_seen: 0, rng: ice_random_u64() | 1, now: now,
    };
    if a.tie_breaker == 0 { a.tie_breaker = ice_random_u64(); }
    if cfg.ufrag.len > 0 { a.ufrag.append(cfg.ufrag); } else { a.ufrag = ice_random_string(8); }
    if cfg.pwd.len > 0 { a.pwd.append(cfg.pwd); } else { a.pwd = ice_random_string(24); }
    return a;
}

fn ice_set_state(a: IceAgent&, s: i64) {
    if a.state == s { return; }
    a.state = s;
    a.changes++;
}

fn ice_state(a: const IceAgent&) -> i64 { a.state }
fn ice_is_controlling(a: const IceAgent&) -> bool { a.controlling }

// Our ufrag and pwd, for the signalling.
fn ice_local_credentials(a: const IceAgent&) -> const u8[:], const u8[:] { return a.ufrag[..], a.pwd[..]; }

// The local candidate for a socket on addr (one per local interface the
// driver binds): its base, the number the driver passes to ice_recv and
// gets back from ice_poll; -1 when there are already ICE_MAX_BASES.
fn ice_add_host(a: IceAgent&, addr: const net::AddrPort&) -> i64 {
    if a.bases.len >= ICE_MAX_BASES || a.locals.len >= ICE_MAX_LOCALS { return -1; }
    let b = a.bases.len;
    let ap = ice_norm(addr);
    a.bases.push(ap);
    var c = ice_candidate();
    c.typ = ICE_HOST;
    c.addr = ap;
    c.base = b;
    c.priority = ice_priority(ICE_HOST, 65535 - b, 1);
    c.foundation = ice_foundation(ICE_HOST, ap.addr, ICE_NONE_ADDR);
    a.locals.push(c);
    let li = a.locals.len - 1;
    for r in a.remotes.len { ice_add_pair(a, li, r); }
    return b;
}

// Starts gathering: a Binding request from each base to each STUN server
// of its address family (not from a loopback base), paced by Ta. The host
// candidates are already there; the server-reflexive ones come as the
// answers do. ice_poll_candidate gives each new one.
fn ice_gather(a: IceAgent&, now: i64) {
    a.now = now;
    if a.gathering != 0 { return; }
    a.gathering = 1;
    a.gather_started = now;
    for b in a.bases.len {
        if net::is_loopback(a.bases[b].addr) { continue; }
        for s in a.cfg.stun_servers.len {
            if a.cfg.stun_servers[s].addr.kind != a.bases[b].addr.kind || a.gather_todo.len == a.gather_todo.cap { continue; }
            a.gather_todo.push(b * 4 + s);
        }
    }
    if a.gather_todo.len == 0 { a.gathering = 2; }
    if a.next_check == 0 || a.next_check > now { a.next_check = now; }
}

fn ice_gathering_complete(a: const IceAgent&) -> bool { a.gathering == 2 }

// The next local candidate not yet given (trickle: one at a time as they
// are gathered), and whether there was one. Peer-reflexive ones are not
// signalled.
fn ice_poll_candidate(a: IceAgent&) -> Candidate, bool {
    while a.announced < a.locals.len {
        let k = a.announced;
        a.announced++;
        if a.locals[k].typ != ICE_PRFLX { return a.locals[k], true; }
    }
    return ice_candidate(), false;
}

fn ice_set_remote_credentials(a: IceAgent&, ufrag: const u8[:], pwd: const u8[:]) {
    a.remote_ufrag.clear();
    a.remote_ufrag.append(ufrag);
    a.remote_pwd.clear();
    a.remote_pwd.append(pwd);
    a.has_remote = true;
}

// The peer's candidate: paired with each base of its address family.
// False for one not taken: not UDP, not component 1, a ufrag that is
// not the peer's current one, no room.
fn ice_add_remote_candidate(a: IceAgent&, c: const Candidate&, now: i64) -> bool {
    a.now = now;
    if c.transport[..] != "udp" || c.component != 1 || c.addr.addr.kind == 0 || c.typ == ICE_RELAY { return false; }
    if c.ufrag.len > 0 && a.has_remote && c.ufrag[..] != a.remote_ufrag[..] { return false; }
    let ap = ice_norm(c.addr);
    for r in a.remotes.len {
        if !ice_same(a.remotes[r].addr, ap) { continue; }
        // Signalled after a check made it peer-reflexive: it takes the
        // signalled type and priority (RFC 8838 §11.3 has the pairs stay).
        if a.remotes[r].typ == ICE_PRFLX && c.typ != ICE_PRFLX {
            a.remotes[r].typ = c.typ;
            a.remotes[r].priority = c.priority;
            a.remotes[r].foundation = c.foundation;
            ice_reprioritize(a);
        }
        return true;
    }
    if a.remotes.len >= ICE_MAX_REMOTES { return false; }
    var rc = copy(c);
    rc.addr = ap;
    rc.base = -1;
    a.remotes.push(rc);
    let r = a.remotes.len - 1;
    for li in a.locals.len { ice_add_pair(a, li, r); }
    return true;
}

// The peer has no more candidates (RFC 8838 §13): with every pair failed
// the agent may now fail.
fn ice_end_of_candidates(a: IceAgent&) { a.remote_done = true; }

// Pairs local candidate li with remote r if they go together: a host
// candidate (§6.1.2.4 replaces a server-reflexive one by its base, the
// same pair), the same address family. Its state: waiting, unless a pair
// of its foundation is waiting or in progress already (RFC 8838 §10).
// The pair's index, or -1.
fn ice_add_pair(a: IceAgent&, li: i64, r: i64) -> i64 {
    let l = a.locals[li];
    let rc = a.remotes[r];
    if l.typ != ICE_HOST || l.addr.addr.kind != rc.addr.addr.kind { return -1; }
    // A loopback base reaches only a loopback peer, and the other way round.
    if net::is_loopback(l.addr.addr) != net::is_loopback(rc.addr.addr) { return -1; }
    for p in a.pairs.len { if a.pairs[p].local == li && a.pairs[p].remote == r { return p; } }
    if a.pairs.len >= ICE_MAX_PAIRS { return -1; }
    var p = ice_pair();
    p.local = li;
    p.remote = r;
    p.priority = ice_pair_prio(a, li, r);
    p.state = ICE_PAIR_WAITING;
    for q in a.pairs.len {
        let s = a.pairs[q].state;
        if (s == ICE_PAIR_WAITING || s == ICE_PAIR_IN_PROGRESS) && ice_same_foundation(a, q, li, r) { p.state = ICE_PAIR_FROZEN; }
    }
    a.pairs.push(p);
    if a.next_check == 0 || a.next_check > a.now { a.next_check = ::max(a.now, a.next_check); }
    return a.pairs.len - 1;
}

fn ice_pair_prio(a: const IceAgent&, li: i64, r: i64) -> u64 {
    let lp = a.locals[li].priority;
    let rp = a.remotes[r].priority;
    return if a.controlling { ice_pair_priority(lp, rp) } else { ice_pair_priority(rp, lp) };
}

fn ice_same_foundation(a: const IceAgent&, q: i64, li: i64, r: i64) -> bool {
    return a.locals[a.pairs[q].local].foundation[..] == a.locals[li].foundation[..]
        && a.remotes[a.pairs[q].remote].foundation[..] == a.remotes[r].foundation[..];
}

fn ice_reprioritize(a: IceAgent&) {
    for &p in a.pairs { p.priority = ice_pair_prio(a, p.local, p.remote); }
}

// Starts the checks in the controlling role (pion's Dial), with the
// peer's credentials.
fn ice_dial(a: IceAgent&, ufrag: const u8[:], pwd: const u8[:], now: i64) {
    a.controlling = true;
    ice_start(a, ufrag, pwd, now);
}

// Starts the checks in the controlled role (pion's Accept).
fn ice_accept(a: IceAgent&, ufrag: const u8[:], pwd: const u8[:], now: i64) {
    a.controlling = false;
    ice_start(a, ufrag, pwd, now);
}

fn ice_start(a: IceAgent&, ufrag: const u8[:], pwd: const u8[:], now: i64) {
    a.now = now;
    ice_set_remote_credentials(a, ufrag, pwd);
    a.started = true;
    a.check_start = now;
    ice_reprioritize(a);
    // The first state of the checklist (§6.1.2.6): for each foundation the
    // pair of highest priority waits, the rest are frozen.
    for p in a.pairs.len {
        if a.pairs[p].state != ICE_PAIR_WAITING && a.pairs[p].state != ICE_PAIR_FROZEN { continue; }
        var best = true;
        for q in a.pairs.len {
            if q == p || !ice_same_foundation(a, q, a.pairs[p].local, a.pairs[p].remote) { continue; }
            if a.pairs[q].priority > a.pairs[p].priority { best = false; }
        }
        a.pairs[p].state = if best { ICE_PAIR_WAITING } else { ICE_PAIR_FROZEN };
    }
    if a.state == ICE_NEW { ice_set_state(a, ICE_CHECKING); }
    a.next_check = now;
}

// ICE restart (§9): new local credentials (these, or random when empty),
// the peer's forgotten until set again, the checks begun anew. The host
// and server-reflexive candidates stay, and are given by ice_poll_candidate
// again; the selected pair's route stays usable until a new one is
// selected, for at most consent_timeout.
fn ice_restart(a: IceAgent&, ufrag: const u8[:], pwd: const u8[:], now: i64) {
    a.now = now;
    a.ufrag.clear();
    if ufrag.len > 0 { a.ufrag.append(ufrag); } else { a.ufrag = ice_random_string(8); }
    a.pwd.clear();
    if pwd.len > 0 { a.pwd.append(pwd); } else { a.pwd = ice_random_string(24); }
    a.remote_ufrag.clear();
    a.remote_pwd.clear();
    a.has_remote = false;
    a.remotes.clear();
    a.remote_done = false;
    a.pairs.clear();
    a.triggered.clear();
    for &t in a.txs { if t.kind != ICE_TX_GATHER { t.used = false; } }
    // Peer-reflexive local candidates were learned from the old checks.
    var keep: Candidate[..16] = [];
    for c in a.locals { if c.typ != ICE_PRFLX { keep.push(c); } }
    a.locals = keep;
    a.announced = 0;
    a.started = false;
    a.selected = -1;
    a.first_valid = 0;
    // The old route has no consent checks now (the old credentials are
    // gone): it gets a fresh consent_timeout, for the restart to finish in.
    a.last_consent = now;
    a.last_recv = now;
    a.check_start = now;
    a.next_check = now;
    if a.state != ICE_CLOSED { ice_set_state(a, ICE_CHECKING); }
}

// Closes the agent: nothing more is sent or taken.
fn ice_close(a: IceAgent&) {
    ice_set_state(a, ICE_CLOSED);
    a.out_r = a.out_w;
    a.has_selected = false;
    a.selected = -1;
}

// The selected pair: its local candidate (peer-reflexive when the peer
// saw another address than the base's) and the remote one, and whether
// there is one.
fn ice_selected_pair(a: const IceAgent&) -> Candidate, Candidate, bool {
    return a.sel_local, a.sel_remote, a.has_selected;
}

// Where the caller sends its own datagrams: the base and the remote
// address of the selected pair; false with none, or with consent lost
// (failed) or the agent closed (RFC 7675 §5.1: stop sending).
fn ice_route(a: const IceAgent&) -> i64, net::AddrPort, bool {
    let ok = a.has_selected && a.state != ICE_FAILED && a.state != ICE_CLOSED;
    return a.sel_base, a.sel_remote.addr, ok;
}

// --- Sending ---------------------------------------------------------------------------

fn ice_queue(a: IceAgent&, base: i64, to: const net::AddrPort&, d: const u8[:]) {
    if a.out_w - a.out_r >= ICE_OUTBOX || d.len > 576 { return; }
    let k = a.out_w % ICE_OUTBOX;
    a.out[k].base = base;
    a.out[k].to = to;
    a.out[k].data.clear();
    a.out[k].data.append(d);
    a.out_w++;
}

// The next datagram to send, its base and where to: empty when there is
// nothing (the timers due by now have run first).
fn ice_poll(a: IceAgent&, now: i64) -> u8[>..], i64, net::AddrPort {
    var d: u8[>..] = [];
    ice_tick(a, now);
    if a.out_r == a.out_w { return d, -1, ice_no_addr_port(); }
    let k = a.out_r % ICE_OUTBOX;
    a.out_r++;
    d.append(a.out[k].data);
    return d, a.out[k].base, a.out[k].to;
}

fn ice_free_tx(a: const IceAgent&) -> i64 {
    for k in ICE_MAX_TXS { if !a.txs[k].used { return k; } }
    return -1;
}

// Starts a transaction for req (its first send now): its slot, or -1.
fn ice_start_tx(a: IceAgent&, kind: i64, base: i64, to: const net::AddrPort&, req: const u8[:], rto: i64, rc: i64, rm: i64) -> i64 {
    let k = ice_free_tx(a);
    if k < 0 { return -1; }
    a.txs[k].used = true;
    a.txs[k].kind = kind;
    a.txs[k].pair = -1;
    a.txs[k].base = base;
    a.txs[k].server = -1;
    a.txs[k].to = to;
    a.txs[k].use_candidate = false;
    a.txs[k].controlling = a.controlling;
    a.txs[k].cancelled = false;
    a.txs[k].first_sent = a.now;
    a.txs[k].t = stun_transaction(req, a.now, rto, rc, rm);
    if stun_tx_due(a.txs[k].t, a.now) { ice_queue(a, base, to, a.txs[k].t.req); }
    return k;
}

// A Binding request for a check on pair p (§7.2.4): USERNAME, PRIORITY
// (what a peer-reflexive candidate from this base would have), the role
// and tie-breaker, USE-CANDIDATE when nominating, integrity with the
// peer's password, FINGERPRINT.
fn ice_check_request(a: const IceAgent&, p: i64, use_candidate: bool) -> u8[>..] {
    let l = a.locals[a.pairs[p].local];
    var req: u8[>..] = [];
    stun_begin(req, STUN_BINDING_REQUEST, stun_new_tid());
    var user: u8[>..] = [];
    format(user, a.remote_ufrag, ":", a.ufrag);
    stun_add(req, STUN_ATTR_USERNAME, user);
    stun_add_u32(req, STUN_ATTR_PRIORITY, ice_priority(ICE_PRFLX, 65535 - l.base, l.component));
    if a.controlling { stun_add_u64(req, STUN_ATTR_ICE_CONTROLLING, a.tie_breaker); }
    else { stun_add_u64(req, STUN_ATTR_ICE_CONTROLLED, a.tie_breaker); }
    if use_candidate { stun_add_flag(req, STUN_ATTR_USE_CANDIDATE); }
    stun_add_integrity(req, a.remote_pwd);
    stun_add_fingerprint(req);
    return req;
}

// A check on pair p, now: false when no transaction slot is free.
fn ice_send_check(a: IceAgent&, p: i64, kind: i64) -> bool {
    let use_candidate = a.controlling && a.pairs[p].nominating && kind == ICE_TX_CHECK;
    let req = ice_check_request(a, p, use_candidate);
    let l = a.locals[a.pairs[p].local];
    let to = a.remotes[a.pairs[p].remote].addr;
    var k: i64 = -1;
    if kind == ICE_TX_CONSENT {
        // Consent checks are not sent again: the next one comes instead.
        k = ice_start_tx(a, kind, l.base, to, req, a.cfg.consent_interval, 1, 1);
    } else {
        // RTO for checks (§14.3): Ta for each pair waiting or in progress, at least 500 ms.
        var busy = 0;
        for q in a.pairs { if q.state == ICE_PAIR_WAITING || q.state == ICE_PAIR_IN_PROGRESS { busy++; } }
        k = ice_start_tx(a, kind, l.base, to, req, ::max(STUN_RTO, a.cfg.check_interval * busy), STUN_RC, STUN_RM);
    }
    if k < 0 { return false; }
    a.txs[k].pair = p;
    a.txs[k].use_candidate = use_candidate;
    if kind == ICE_TX_CHECK {
        a.pairs[p].tx = k;
        if a.pairs[p].state != ICE_PAIR_SUCCEEDED { a.pairs[p].state = ICE_PAIR_IN_PROGRESS; }
    }
    return true;
}

fn ice_send_response(a: IceAgent&, base: i64, to: const net::AddrPort&, m: const StunMsg&) {
    var resp: u8[>..] = [];
    stun_begin(resp, STUN_BINDING_SUCCESS, m.tid);
    stun_add_xor_mapped_address(resp, to);
    stun_add_integrity(resp, a.pwd);
    stun_add_fingerprint(resp);
    ice_queue(a, base, to, resp);
}

// An error response; with integrity unless the request's failed (400, 401).
fn ice_send_error(a: IceAgent&, base: i64, to: const net::AddrPort&, m: const StunMsg&, code: i64, unknown: const u16[:]) {
    var resp: u8[>..] = [];
    stun_begin(resp, STUN_BINDING_ERROR, m.tid);
    stun_add_error_code(resp, code, stun_reason(code));
    if unknown.len > 0 { stun_add_unknown_attributes(resp, unknown); }
    if code != STUN_ERR_BAD_REQUEST && code != STUN_ERR_UNAUTHORIZED { stun_add_integrity(resp, a.pwd); }
    stun_add_fingerprint(resp);
    ice_queue(a, base, to, resp);
}

// --- Receiving -------------------------------------------------------------------------

// A datagram that came to base from `from`: STUN for the agent (answered,
// or a response taken), the caller's data, or dropped.
fn ice_recv(a: IceAgent&, base: i64, from: const net::AddrPort&, d: const u8[:], now: i64) -> i64 {
    a.now = now;
    if a.state == ICE_CLOSED || base < 0 || base >= a.bases.len || d.len == 0 { return ICE_RECV_DROPPED; }
    let src = ice_norm(from);
    if demux_kind(d[0]) == DEMUX_STUN && !stun_is_message(d) { return ICE_RECV_DROPPED; }
    if demux_kind(d[0]) != DEMUX_STUN {
        if !ice_known_remote(a, src) { return ICE_RECV_DROPPED; }
        ice_heard(a, base, src);
        return ICE_RECV_DATA;
    }
    let m, ok = stun_decode(d);
    if !ok { return ICE_RECV_DROPPED; }
    if m.fingerprint_at >= 0 && !stun_check_fingerprint(m, d) { return ICE_RECV_DROPPED; }
    let cl = stun_class(m.typ);
    if stun_method(m.typ) != STUN_METHOD_BINDING { return ICE_RECV_DROPPED; }
    if cl == STUN_CLASS_REQUEST { return ice_request(a, base, src, m, d); }
    if cl == STUN_CLASS_SUCCESS || cl == STUN_CLASS_ERROR { return ice_response(a, base, src, m, d); }
    // A Binding indication: a keepalive (§11), nothing to do.
    if ice_known_remote(a, src) { ice_heard(a, base, src); }
    return ICE_RECV_STUN;
}

fn ice_known_remote(a: const IceAgent&, src: const net::AddrPort&) -> bool {
    for r in a.remotes { if ice_same(r.addr, src) { return true; } }
    return a.has_selected && ice_same(a.sel_remote.addr, src);
}

// Something came on the selected route: it is alive.
fn ice_heard(a: IceAgent&, base: i64, src: const net::AddrPort&) {
    if !a.has_selected || base != a.sel_base || !ice_same(a.sel_remote.addr, src) { return; }
    a.last_recv = a.now;
    if a.state == ICE_DISCONNECTED { ice_set_state(a, ICE_CONNECTED); }
}

fn ice_host_of(a: const IceAgent&, base: i64) -> i64 {
    for k in a.locals.len { if a.locals[k].typ == ICE_HOST && a.locals[k].base == base { return k; } }
    return -1;
}

// A Binding request (§7.3): authenticated with our password and ufrag,
// a role conflict settled, answered; its source learned as a
// peer-reflexive candidate if new; a triggered check; USE-CANDIDATE.
fn ice_request(a: IceAgent&, base: i64, src: const net::AddrPort&, m: const StunMsg&, d: const u8[:]) -> i64 {
    let none: u16[0] = [];
    let user, has_user = stun_username(m, d);
    if !has_user || m.integrity_at < 0 {
        ice_send_error(a, base, src, m, STUN_ERR_BAD_REQUEST, none);
        return ICE_RECV_STUN;
    }
    let colon = position(user, ':');
    if colon < 0 || user[..colon] != a.ufrag[..] || !stun_check_integrity(m, d, a.pwd) {
        ice_send_error(a, base, src, m, STUN_ERR_UNAUTHORIZED, none);
        return ICE_RECV_STUN;
    }
    let unknown = stun_unknown_required(m);
    if unknown.len > 0 {
        ice_send_error(a, base, src, m, STUN_ERR_UNKNOWN_ATTRIBUTE, unknown);
        return ICE_RECV_STUN;
    }
    let prio, has_prio = stun_priority(m, d);
    if !has_prio {
        ice_send_error(a, base, src, m, STUN_ERR_BAD_REQUEST, none);
        return ICE_RECV_STUN;
    }
    // A role conflict (§7.3.1.1): the larger tie-breaker controls.
    if a.started {
        let theirs_c, peer_controlling = stun_get_u64(m, d, STUN_ATTR_ICE_CONTROLLING);
        let theirs_d, peer_controlled = stun_get_u64(m, d, STUN_ATTR_ICE_CONTROLLED);
        if a.controlling && peer_controlling {
            if a.tie_breaker >= theirs_c {
                ice_send_error(a, base, src, m, STUN_ERR_ROLE_CONFLICT, none);
                return ICE_RECV_STUN;
            }
            ice_switch_role(a);
        } else if !a.controlling && peer_controlled {
            if a.tie_breaker >= theirs_d { ice_switch_role(a); }
            else {
                ice_send_error(a, base, src, m, STUN_ERR_ROLE_CONFLICT, none);
                return ICE_RECV_STUN;
            }
        }
    }
    ice_send_response(a, base, src, m);
    ice_heard(a, base, src);

    // The source: a remote candidate, or a new peer-reflexive one (§7.3.1.3).
    var r: i64 = -1;
    for k in a.remotes.len { if ice_same(a.remotes[k].addr, src) { r = k; } }
    if r < 0 {
        if a.remotes.len >= ICE_MAX_REMOTES { return ICE_RECV_STUN; }
        var c = ice_candidate();
        c.typ = ICE_PRFLX;
        c.addr = src;
        c.priority = prio;
        a.prflx_seen++;
        c.foundation.clear();
        format(c.foundation, "prflx", a.prflx_seen);
        a.remotes.push(c);
        r = a.remotes.len - 1;
    }
    let li = ice_host_of(a, base);
    if li < 0 { return ICE_RECV_STUN; }
    let p = ice_add_pair(a, li, r);
    if p < 0 { return ICE_RECV_STUN; }

    // The triggered check (§7.3.1.4).
    let s = a.pairs[p].state;
    if s == ICE_PAIR_IN_PROGRESS {
        let t = a.pairs[p].tx;
        if t >= 0 && a.txs[t].used { a.txs[t].cancelled = true; }
    }
    if s != ICE_PAIR_SUCCEEDED {
        a.pairs[p].state = ICE_PAIR_WAITING;
        ice_trigger(a, p);
    }
    // Nomination (§7.3.1.5), as the controlled agent.
    if !a.controlling && stun_has(m, STUN_ATTR_USE_CANDIDATE) {
        if a.pairs[p].state == ICE_PAIR_SUCCEEDED {
            a.pairs[p].nominated = true;
            ice_select(a, p);
        } else {
            a.pairs[p].nominate_on_success = true;
        }
    }
    return ICE_RECV_STUN;
}

fn ice_trigger(a: IceAgent&, p: i64) {
    for q in a.triggered { if q == p { return; } }
    if a.triggered.len < a.triggered.cap { a.triggered.push(p); }
    if a.next_check == 0 { a.next_check = a.now; }
}

fn ice_switch_role(a: IceAgent&) {
    a.controlling = !a.controlling;
    ice_reprioritize(a);
    for &p in a.pairs { p.nominating = false; p.nominate_on_success = false; }
}

fn ice_find_tx(a: const IceAgent&, m: const StunMsg&) -> i64 {
    for k in ICE_MAX_TXS { if a.txs[k].used && a.txs[k].t.tid[..] == m.tid[..] { return k; } }
    return -1;
}

// A response to one of our requests: a STUN server's (gathering), or the
// peer's to a check or a consent check (§7.2.5).
fn ice_response(a: IceAgent&, base: i64, src: const net::AddrPort&, m: const StunMsg&, d: const u8[:]) -> i64 {
    let k = ice_find_tx(a, m);
    if k < 0 { return ICE_RECV_DROPPED; }
    if a.txs[k].kind == ICE_TX_GATHER { return ice_gather_response(a, k, base, src, m, d); }
    if !stun_check_integrity(m, d, a.remote_pwd) { return ICE_RECV_DROPPED; }
    let tx = a.txs[k];
    a.txs[k].used = false;
    let p = tx.pair;
    if p < 0 || p >= a.pairs.len { return ICE_RECV_STUN; }
    ice_heard(a, base, src);
    // Not symmetric: the response came from elsewhere, or to another base.
    if !ice_same(src, tx.to) || base != tx.base {
        if tx.kind == ICE_TX_CHECK { ice_pair_failed(a, p); }
        return ICE_RECV_STUN;
    }
    if stun_class(m.typ) == STUN_CLASS_ERROR {
        let code, reason, has = stun_error_code(m, d);
        if has && code == STUN_ERR_ROLE_CONFLICT {
            // §7.2.5.1: take the other role (unless that already happened)
            // and check the pair again.
            if tx.controlling == a.controlling { ice_switch_role(a); }
            if a.pairs[p].state != ICE_PAIR_SUCCEEDED { a.pairs[p].state = ICE_PAIR_WAITING; }
            ice_trigger(a, p);
        } else if tx.kind == ICE_TX_CHECK {
            ice_pair_failed(a, p);
        }
        return ICE_RECV_STUN;
    }
    if tx.kind == ICE_TX_CONSENT {
        if p == a.selected { a.last_consent = a.now; }
        return ICE_RECV_STUN;
    }
    let mapped0, has_mapped = stun_xor_mapped_address(m, d);
    if !has_mapped { ice_pair_failed(a, p); return ICE_RECV_STUN; }
    let mapped = ice_norm(mapped0);
    // The valid pair's local candidate: the one with the address the peer
    // saw, or a new peer-reflexive one (§7.2.5.3.1).
    var vl: i64 = -1;
    for j in a.locals.len { if a.locals[j].base == base && ice_same(a.locals[j].addr, mapped) { vl = j; } }
    if vl < 0 && a.locals.len < ICE_MAX_LOCALS {
        var c = ice_candidate();
        c.typ = ICE_PRFLX;
        c.addr = mapped;
        c.base = base;
        c.related = a.bases[base];
        c.priority = ice_priority(ICE_PRFLX, 65535 - base, 1);
        c.foundation = ice_foundation(ICE_PRFLX, a.bases[base].addr, ICE_NONE_ADDR);
        a.locals.push(c);
        vl = a.locals.len - 1;
    }
    if vl < 0 { vl = a.pairs[p].local; }
    a.pairs[p].state = ICE_PAIR_SUCCEEDED;
    a.pairs[p].valid_local = vl;
    a.pairs[p].rtt = a.now - tx.first_sent;
    if a.first_valid == 0 { a.first_valid = ::max(a.now, 1); }     // 0 would read as not yet
    // Pairs of the same foundation are unfrozen (§7.2.5.3.3).
    for q in a.pairs.len {
        if a.pairs[q].state == ICE_PAIR_FROZEN && ice_same_foundation(a, q, a.pairs[p].local, a.pairs[p].remote) {
            a.pairs[q].state = ICE_PAIR_WAITING;
        }
    }
    if p == a.selected { a.last_consent = a.now; }
    if a.controlling && tx.use_candidate {
        a.pairs[p].nominated = true;
        a.pairs[p].nominating = false;
        ice_select(a, p);
    } else if !a.controlling && a.pairs[p].nominate_on_success {
        a.pairs[p].nominated = true;
        ice_select(a, p);
    }
    return ICE_RECV_STUN;
}

fn ice_pair_failed(a: IceAgent&, p: i64) {
    a.pairs[p].state = ICE_PAIR_FAILED;
    a.pairs[p].nominating = false;
}

// A STUN server's answer: a server-reflexive candidate, unless it is the
// base's own address (no NAT: redundant, §5.1.3).
fn ice_gather_response(a: IceAgent&, k: i64, base: i64, src: const net::AddrPort&, m: const StunMsg&, d: const u8[:]) -> i64 {
    let tx = a.txs[k];
    if !ice_same(src, tx.to) || base != tx.base { return ICE_RECV_DROPPED; }
    a.txs[k].used = false;
    if stun_class(m.typ) != STUN_CLASS_SUCCESS { return ICE_RECV_STUN; }
    var mapped, ok = stun_xor_mapped_address(m, d);
    if !ok { mapped, ok = stun_mapped_address(m, d); }
    if !ok { return ICE_RECV_STUN; }
    let ap = ice_norm(mapped);
    for c in a.locals { if ice_same(c.addr, ap) { return ICE_RECV_STUN; } }
    if a.locals.len >= ICE_MAX_LOCALS { return ICE_RECV_STUN; }
    var c = ice_candidate();
    c.typ = ICE_SRFLX;
    c.addr = ap;
    c.base = base;
    c.related = a.bases[base];
    c.priority = ice_priority(ICE_SRFLX, 65535 - base, 1);
    c.foundation = ice_foundation(ICE_SRFLX, a.bases[base].addr, tx.to.addr);
    a.locals.push(c);
    return ICE_RECV_STUN;
}

// Pair p is nominated: it becomes the selected pair, unless one of higher
// priority is selected already. The rest of the checklist is dropped
// (§8.1.2): waiting and frozen pairs fail.
fn ice_select(a: IceAgent&, p: i64) {
    if a.selected == p { return; }
    if a.selected >= 0 && a.pairs[a.selected].nominated && a.pairs[a.selected].priority > a.pairs[p].priority
        && a.pairs[a.selected].state == ICE_PAIR_SUCCEEDED { return; }
    a.selected = p;
    a.has_selected = true;
    let vl = if a.pairs[p].valid_local >= 0 { a.pairs[p].valid_local } else { a.pairs[p].local };
    a.sel_local = a.locals[vl];
    a.sel_remote = a.remotes[a.pairs[p].remote];
    a.sel_base = a.locals[a.pairs[p].local].base;
    a.last_recv = a.now;
    a.last_consent = a.now;
    a.next_consent = a.now + ice_jitter(a, a.cfg.consent_interval);
    for &q in a.pairs { if q.state == ICE_PAIR_WAITING || q.state == ICE_PAIR_FROZEN { q.state = ICE_PAIR_FAILED; } }
    a.triggered.clear();
    if a.state == ICE_CHECKING || a.state == ICE_DISCONNECTED || a.state == ICE_NEW { ice_set_state(a, ICE_CONNECTED); }
}

// --- Timers ---------------------------------------------------------------------------

// Whether a Ta tick would have something to send.
fn ice_has_work(a: const IceAgent&) -> bool {
    if a.gather_todo.len > 0 { return true; }
    if !a.has_remote { return false; }
    if a.triggered.len > 0 { return true; }
    if !a.started || a.selected >= 0 { return false; }
    for p in a.pairs { if p.state == ICE_PAIR_WAITING || p.state == ICE_PAIR_FROZEN { return true; } }
    return false;
}

// When the agent next wants ice_on_timeout (0: no timer).
fn ice_next_timeout(a: const IceAgent&) -> i64 {
    if a.state == ICE_CLOSED || a.state == ICE_FAILED { return 0; }
    if a.out_r != a.out_w { return ::max(a.now, 1); }              // 0 would read as never
    var t: i64 = 0;
    if ice_has_work(a) { t = ::max(a.next_check, 1); }
    for k in ICE_MAX_TXS {
        if !a.txs[k].used { continue; }
        let n = stun_tx_next(a.txs[k].t);
        if n != 0 && (t == 0 || n < t) { t = n; }
    }
    var others: i64[6] = [0; 6];
    if a.gathering == 1 { others[0] = a.gather_started + a.cfg.gather_timeout; }
    // The controlling agent's wait for a better pair, while it has not passed.
    if a.controlling && a.started && a.selected < 0 && a.first_valid != 0 && a.first_valid + a.cfg.nomination_wait > a.now {
        others[1] = a.first_valid + a.cfg.nomination_wait;
    }
    if a.selected >= 0 { others[2] = a.next_consent; }
    if a.has_selected && (a.state == ICE_CONNECTED || a.state == ICE_COMPLETED) { others[3] = a.last_recv + a.cfg.disconnected_timeout; }
    if a.has_selected { others[4] = a.last_consent + a.cfg.consent_timeout; }
    if a.state == ICE_CHECKING && !a.has_selected && a.started { others[5] = a.check_start + a.cfg.failed_timeout; }
    for n in others { if n != 0 && (t == 0 || n < t) { t = n; } }
    return t;
}

fn ice_on_timeout(a: IceAgent&, now: i64) { ice_tick(a, now); }

// Everything due by now: retransmissions and transactions given up,
// gathering's end, a Ta tick, nomination, consent, the state.
fn ice_tick(a: IceAgent&, now: i64) {
    a.now = now;
    if a.state == ICE_CLOSED || a.state == ICE_FAILED { return; }
    for k in ICE_MAX_TXS {
        if !a.txs[k].used { continue; }
        if stun_tx_due(a.txs[k].t, now) {
            if !a.txs[k].cancelled { ice_queue(a, a.txs[k].base, a.txs[k].to, a.txs[k].t.req); }
        } else if a.txs[k].t.state == STUN_TX_TIMEOUT {
            ice_tx_timeout(a, k);
        }
    }
    if a.gathering == 1 {
        var pending = a.gather_todo.len;
        for t in a.txs { if t.used && t.kind == ICE_TX_GATHER { pending++; } }
        if pending == 0 || now >= a.gather_started + a.cfg.gather_timeout {
            a.gathering = 2;
            a.gather_todo.clear();
            for &t in a.txs { if t.used && t.kind == ICE_TX_GATHER { t.used = false; } }
        }
    }
    if a.controlling && a.started { ice_nominate(a, now); }
    // A tick that found nothing it could send waits for the next one too.
    if now >= a.next_check && ice_has_work(a) {
        let sent = ice_ta_tick(a, now);
        a.next_check = now + a.cfg.check_interval;
    }
    ice_consent(a, now);
    ice_update_state(a, now);
}

fn ice_tx_timeout(a: IceAgent&, k: i64) {
    let tx = a.txs[k];
    a.txs[k].used = false;
    if tx.kind != ICE_TX_CHECK || tx.cancelled || tx.pair < 0 || tx.pair >= a.pairs.len { return; }
    if a.pairs[tx.pair].tx == k { ice_pair_failed(a, tx.pair); }
}

// One new transaction, by Ta (§6.1.4.2): a STUN server for gathering, else
// the first triggered check, else the waiting pair of highest priority,
// else a frozen one of a foundation not under way. Whether one was sent.
fn ice_ta_tick(a: IceAgent&, now: i64) -> bool {
    if a.gather_todo.len > 0 {
        let g = a.gather_todo[0];
        for i in 1..a.gather_todo.len { a.gather_todo[i - 1] = a.gather_todo[i]; }
        a.gather_todo.pop();
        let b = g / 4;
        let s = g % 4;
        var req: u8[>..] = [];
        stun_begin(req, STUN_BINDING_REQUEST, stun_new_tid());
        stun_add_fingerprint(req);
        let k = ice_start_tx(a, ICE_TX_GATHER, b, a.cfg.stun_servers[s], req, STUN_RTO, STUN_RC, STUN_RM);
        if k >= 0 { a.txs[k].server = s; }
        return true;
    }
    if !a.has_remote { return false; }
    while a.triggered.len > 0 {
        let p = a.triggered[0];
        for i in 1..a.triggered.len { a.triggered[i - 1] = a.triggered[i]; }
        a.triggered.pop();
        if p >= a.pairs.len { continue; }
        if ice_send_check(a, p, ICE_TX_CHECK) { return true; }
        a.triggered.push(p);           // no transaction free: later
        return false;
    }
    if !a.started || a.selected >= 0 { return false; }
    var best: i64 = -1;
    for p in a.pairs.len {
        if a.pairs[p].state == ICE_PAIR_WAITING && (best < 0 || a.pairs[p].priority > a.pairs[best].priority) { best = p; }
    }
    if best < 0 {
        for p in a.pairs.len {
            if a.pairs[p].state != ICE_PAIR_FROZEN { continue; }
            var busy = false;
            for q in a.pairs.len {
                let s = a.pairs[q].state;
                if (s == ICE_PAIR_WAITING || s == ICE_PAIR_IN_PROGRESS) && ice_same_foundation(a, q, a.pairs[p].local, a.pairs[p].remote) { busy = true; }
            }
            if !busy && (best < 0 || a.pairs[p].priority > a.pairs[best].priority) { best = p; }
        }
    }
    if best < 0 { return false; }
    return ice_send_check(a, best, ICE_TX_CHECK);
}

// Regular nomination (§8.1.1): the controlling agent picks the valid pair
// of highest priority once no pair above it can still succeed, or once
// nomination_wait has passed since the first succeeded; its next check
// carries USE-CANDIDATE, sent at once.
fn ice_nominate(a: IceAgent&, now: i64) {
    if a.selected >= 0 { return; }
    for p in a.pairs { if p.nominating { return; } }
    var best: i64 = -1;
    for p in a.pairs.len {
        if a.pairs[p].state == ICE_PAIR_SUCCEEDED && (best < 0 || a.pairs[p].priority > a.pairs[best].priority) { best = p; }
    }
    if best < 0 { return; }
    var better_pending = false;
    for q in a.pairs {
        let s = q.state;
        if (s == ICE_PAIR_WAITING || s == ICE_PAIR_IN_PROGRESS || s == ICE_PAIR_FROZEN) && q.priority > a.pairs[best].priority { better_pending = true; }
    }
    if better_pending && now < a.first_valid + a.cfg.nomination_wait { return; }
    a.pairs[best].nominating = true;
    if !ice_send_check(a, best, ICE_TX_CHECK) { ice_trigger(a, best); }
}

// Consent freshness on the selected pair (RFC 7675): a check every
// consent_interval or so.
fn ice_consent(a: IceAgent&, now: i64) {
    if a.selected < 0 || !a.has_remote || now < a.next_consent { return; }
    a.next_consent = now + ice_jitter(a, a.cfg.consent_interval);
    let ok = ice_send_check(a, a.selected, ICE_TX_CONSENT);
}

fn ice_update_state(a: IceAgent&, now: i64) {
    if a.has_selected {
        if now >= a.last_consent + a.cfg.consent_timeout {
            ice_set_state(a, ICE_FAILED);       // consent lost: stop sending
            return;
        }
        if (a.state == ICE_CONNECTED || a.state == ICE_COMPLETED) && now >= a.last_recv + a.cfg.disconnected_timeout {
            ice_set_state(a, ICE_DISCONNECTED);
        }
    }
    if a.state == ICE_CONNECTED && a.selected >= 0 && a.remote_done && a.gathering != 1 {
        var busy = false;
        for p in a.pairs { if p.state == ICE_PAIR_IN_PROGRESS || p.state == ICE_PAIR_WAITING { busy = true; } }
        if !busy { ice_set_state(a, ICE_COMPLETED); }
    }
    if a.state == ICE_CHECKING && a.started && !a.has_selected {
        if now >= a.check_start + a.cfg.failed_timeout { ice_set_state(a, ICE_FAILED); return; }
        if a.remote_done && a.gathering != 1 && a.pairs.len > 0 && a.triggered.len == 0 {
            var all_failed = true;
            for p in a.pairs { if p.state != ICE_PAIR_FAILED { all_failed = false; } }
            if all_failed { ice_set_state(a, ICE_FAILED); }
        }
    }
}

// --- Over UDP ---------------------------------------------------------------------------

// The sockets of an agent, one per base, in the order of the bases.
struct IceSockets { fds: i64[..8] }

fn ice_now() -> i64 { time_ns() / 1000 }

// The machine's addresses to gather host candidates on. goose-net has no
// list of interfaces, so this is the address the system would send from
// toward the Internet, IPv4 and IPv6 (a UDP socket "connected" to a
// public address and asked its local address: no datagram goes out),
// and with `loopback` 127.0.0.1 too.
fn ice_local_addresses(loopback: bool) -> net::Addr[>..] {
    var out: net::Addr[>..] = [];
    let probes: const u8[:][2] = ["192.0.2.1", "2001:db8::1"];
    for p in probes {
        let fd = net::dial_udp(p, 9);
        if fd < 0 { continue; }
        let ap, e = net::local_addr(fd);
        net::close(fd);
        if e < 0 { continue; }
        let a = net::unmap(ap.addr);
        if a.kind == 0 || net::is_unspecified(a) || net::is_loopback(a) { continue; }
        out.push(a);
    }
    if loopback { out.push(net::addr_v4(127, 0, 0, 1)); }
    return out;
}

// A socket on addr (an address as text), its port the first free one in
// port_min..port_max (port_min 0: one the system picks), and its host
// candidate: the base, or a net error.
fn ice_bind(a: IceAgent&, s: IceSockets&, addr: const u8[:], port_min: i64, port_max: i64) -> i64 {
    if s.fds.len >= s.fds.cap { return net::ERR_ARG; }
    var fd: i64 = -1;
    if port_min == 0 {
        fd = net::listen_udp(addr, 0);
    } else {
        let span = port_max - port_min + 1;
        let start = (ice_random_u64() % span as! u64) as! i64;
        for i in span {
            fd = net::listen_udp(addr, port_min + (start + i) % span);
            if fd >= 0 { break; }
        }
    }
    if fd < 0 { return fd; }
    let ap, e = net::local_addr(fd);
    if e < 0 { net::close(fd); return e; }
    let b = ice_add_host(a, ap);
    if b < 0 { net::close(fd); return net::ERR_ARG; }
    s.fds.push(fd);
    return b;
}

// What the agent has to send, sent.
fn ice_flush(s: const IceSockets&, a: IceAgent&) {
    for k in 64 {
        let d, base, to = ice_poll(a, ice_now());
        if d.len == 0 { break; }
        if base >= 0 && base < s.fds.len { let n = net::send_to(s.fds[base], d, to); }
    }
}

// One round: what the agent has goes out, the sockets are waited on up
// to max_ms (less when a timer is due sooner), every datagram there is
// taken, timers fire, what the agent has goes out again. A datagram that
// is the caller's (not STUN, from the peer) is given to the block.
fn ice_step<F>(s: const IceSockets&, a: IceAgent&, max_ms: i64) {
    ice_flush(s, a);
    let now0 = ice_now();
    var timeout = max_ms;
    let t = ice_next_timeout(a);
    if t != 0 { timeout = ::max(::min((t - now0 + 999) / 1000, max_ms), 1); }
    var want: u8[8] = [0; 8];
    var ready: u8[8] = [0; 8];
    for i in s.fds.len { want[i] = net::WANT_READ; }
    var buf: u8[2048] = [0; 2048];
    let n = net::poll(s.fds, want[..s.fds.len], ready[..s.fds.len], ::max(timeout, 1) as! i32);
    if n > 0 {
        for b in s.fds.len {
            if ready[b] == 0 { continue; }
            for j in 64 {
                let got, from = net::recv_from(s.fds[b], buf, -1);
                if got <= 0 { break; }
                let d = buf[..got];
                if ice_recv(a, b, from, d, ice_now()) == ICE_RECV_DATA { F(d); }
            }
        }
    }
    ice_on_timeout(a, ice_now());
    ice_flush(s, a);
}

// data on the selected pair: its length, or a net error (net::ERR_ARG
// with no route).
fn ice_send(s: const IceSockets&, a: const IceAgent&, data: const u8[:]) -> i64 {
    let base, to, ok = ice_route(a);
    if !ok || base < 0 || base >= s.fds.len { return net::ERR_ARG; }
    return net::send_to(s.fds[base], data, to);
}

fn ice_close_sockets(s: IceSockets&) {
    for fd in s.fds { net::close(fd); }
    s.fds.clear();
}
