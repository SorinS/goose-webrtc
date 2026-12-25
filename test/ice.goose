// ICE: two agents in one program, their datagrams carried in memory with
// a simulated clock: host candidates, connected both ways with data
// handed up; a channel that drops and reorders; role conflicts both ways;
// one side behind a NAT that changes the port, so that peer-reflexive
// candidates appear on both sides; server-reflexive gathering against a
// STUN server here, and one that never answers; trickle with checks
// arriving before the credentials; consent lost and regained; ICE
// restart; failure with nothing reachable; candidate strings; the RFC
// 7983 demux. Then the UDP driver over 127.0.0.1.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v1.0.0";
import net from "SorinS/goose-net@v1.0.0";
import webrtc.stun;
import webrtc.ice;
import webrtc.udp;

var checks = 0;

fn check(ok: bool, what: const u8[:]) {
    checks++;
    if !ok {
        print("FAIL ", what);
        exit(1);
    }
}

let NOW0: i64 = 1800000000000000;

// A deterministic generator, for loss and reordering.
var seed: u64 = 12345;
fn rnd(n: i64) -> i64 {
    seed = seed * 6364136223846793005 + 1442695040888963407;
    return ((seed >> 33) % n as! u64) as! i64;
}

fn ap(s: const u8[:]) -> webrtc::AddrPort {
    let a, ok = webrtc::addr_port_parse(s);
    assert(ok);
    return a;
}

// A datagram in flight: to agent dst's base 0, from an address, arriving at `at`.
struct Flight { dst: i64, from: webrtc::AddrPort, data: u8[..600], at: i64 }

struct World {
    ag: webrtc::IceAgent[2],
    hosts: webrtc::AddrPort[2],         // each agent's one socket
    nat: bool[2],                    // behind a NAT, which maps its socket to public
    public: webrtc::AddrPort[2],
    stun: webrtc::AddrPort,             // a STUN server's address
    stun_answers: bool,
    cut: bool,                       // nothing passes between the agents
    loss: i64,                       // percent dropped; with loss on, latency varies (reordering)
    flights: Flight[..256],
    now: i64,
    data_got: i64[2],
    stun_sent: i64[2],
}

var w: World;

fn reset(loss: i64) {
    w.flights.clear();
    w.now = NOW0;
    w.loss = loss;
    w.cut = false;
    w.nat = [false, false];
    w.hosts = [ap("192.0.2.10:4000"), ap("198.51.100.20:5000")];
    w.public = [ap("192.0.2.10:4000"), ap("198.51.100.20:5000")];
    w.stun = ap("203.0.113.1:3478");
    w.stun_answers = true;
    w.data_got = [0, 0];
    w.stun_sent = [0, 0];
}

fn config(ufrag: const u8[:], pwd: const u8[:], tb: u64) -> webrtc::IceConfig {
    var c = webrtc::IceConfig { .. };
    c.ufrag.append(ufrag);
    c.pwd.append(pwd);
    c.tie_breaker = tb;
    return c;
}

// Both agents made, each with its host candidate.
fn make(ca: webrtc::IceConfig, cb: webrtc::IceConfig) {
    w.ag[0] = webrtc::ice_new_agent(ca, w.now);
    w.ag[1] = webrtc::ice_new_agent(cb, w.now);
    for i in 2 { check(webrtc::ice_add_host(w.ag[i], w.hosts[i]) == 0, "base 0"); }
}

// Every local candidate of agent i not yet given, to agent j.
fn signal(i: i64, j: i64) {
    loop {
        let c, ok = webrtc::ice_poll_candidate(w.ag[i]);
        if !ok { break; }
        // Through the string form, as signalling would carry it.
        let s = webrtc::candidate_string(c);
        let back, okp = webrtc::ice_parse_candidate(s);
        check(okp, "a candidate string parses");
        let taken = webrtc::ice_add_remote_candidate(w.ag[j], back, w.now);
    }
}

fn creds(i: i64) -> u8[..256], u8[..256] {
    let u, p = webrtc::ice_local_credentials(w.ag[i]);
    var uu: u8[..256] = [];
    var pp: u8[..256] = [];
    uu.append(u);
    pp.append(p);
    return uu, pp;
}

// A datagram agent i sends from its base to `to`: through its NAT, to the
// other agent or the STUN server, perhaps lost.
fn route(i: i64, to: const webrtc::AddrPort&, d: const u8[:]) {
    let src = if w.nat[i] { w.public[i] } else { w.hosts[i] };
    if webrtc::stun_same_addr_port(to, w.stun) {
        w.stun_sent[i]++;
        if !w.stun_answers { return; }
        let m, ok = webrtc::stun_decode(d);
        if !ok || m.typ != webrtc::STUN_BINDING_REQUEST { return; }
        var resp: u8[>..] = [];
        webrtc::stun_begin(resp, webrtc::STUN_BINDING_SUCCESS, m.tid);
        webrtc::stun_add_xor_mapped_address(resp, src);
        webrtc::stun_add_fingerprint(resp);
        launch(i, w.stun, resp);
        return;
    }
    let j = 1 - i;
    let reach = if w.nat[j] { w.public[j] } else { w.hosts[j] };
    if w.cut || !webrtc::stun_same_addr_port(to, reach) { return; }
    launch(j, src, d);
}

fn launch(dst: i64, from: const webrtc::AddrPort&, d: const u8[:]) {
    if w.loss > 0 && rnd(100) < w.loss { return; }
    if w.flights.len == w.flights.cap { return; }
    let lat = if w.loss > 0 { 1000 + rnd(4) * 1000 } else { 1000 };
    var f = Flight { dst: dst, from: from, data: [], at: w.now + lat };
    f.data.append(d);
    w.flights.push(f);
}

fn pump(i: i64) {
    for k in 64 {
        let d, base, to = webrtc::ice_poll(w.ag[i], w.now);
        if d.len == 0 { break; }
        check(base == 0, "sent from base 0");
        route(i, to, d);
    }
}

// The earliest flight due by now, delivered; false when none is.
fn deliver_one() -> bool {
    var k: i64 = -1;
    for f, n in w.flights { if f.at <= w.now && (k < 0 || f.at < w.flights[k].at) { k = n; } }
    if k < 0 { return false; }
    let f = w.flights[k];
    for n in k + 1..w.flights.len { w.flights[n - 1] = w.flights[n]; }
    w.flights.pop();
    let got = webrtc::ice_recv(w.ag[f.dst], 0, f.from, f.data, w.now);
    if got == webrtc::ICE_RECV_DATA { w.data_got[f.dst]++; }
    return true;
}

// Runs the world until F holds or the clock reaches `until`: datagrams
// go across, timers fire as the clock reaches them. Whether F held.
fn run<F>(until: i64) -> bool {
    for step in 400000 {
        for i in 2 { pump(i); }
        if F() { return true; }
        var t: i64 = 0;
        for f in w.flights { if t == 0 || f.at < t { t = f.at; } }
        for i in 2 {
            let n = webrtc::ice_next_timeout(w.ag[i]);
            if n != 0 && (t == 0 || n < t) { t = n; }
        }
        if t == 0 || t > until { w.now = until; return F(); }
        if t > w.now { w.now = t; }
        while deliver_one() { }
        for i in 2 {
            let n = webrtc::ice_next_timeout(w.ag[i]);
            if n != 0 && n <= w.now { webrtc::ice_on_timeout(w.ag[i], w.now); }
        }
    }
    return false;
}

fn up(s: i64) -> bool { s == webrtc::ICE_CONNECTED || s == webrtc::ICE_COMPLETED }
fn both_up() -> bool { up(webrtc::ice_state(w.ag[0])) && up(webrtc::ice_state(w.ag[1])) }

fn describe(i: i64) -> u8[>..] {
    let l, r, ok = webrtc::ice_selected_pair(w.ag[i]);
    if !ok { return str("no pair"); }
    return str(webrtc::ice_type_name(l.typ), " ", l.addr, " -> ", webrtc::ice_type_name(r.typ), " ", r.addr);
}

// Each side's selected pair is the other's, mirrored.
fn pairs_agree() -> bool {
    let la, ra, oka = webrtc::ice_selected_pair(w.ag[0]);
    let lb, rb, okb = webrtc::ice_selected_pair(w.ag[1]);
    let ea = if w.nat[0] { w.public[0] } else { la.addr };
    return oka && okb && webrtc::stun_same_addr_port(la.addr, rb.addr) && webrtc::stun_same_addr_port(lb.addr, ra.addr)
        && webrtc::stun_same_addr_port(ea, rb.addr);
}

// Application data both ways on the selected route: handed up as data.
fn data_both_ways(n: i64) {
    let before0 = w.data_got[0];
    let before1 = w.data_got[1];
    for k in n {
        for i in 2 {
            let base, to, ok = webrtc::ice_route(w.ag[i]);
            check(ok && base == 0, "a route");
            let rtp: u8[12] = [0x80, 96, 0, k as! u8, 0, 0, 0, 0, 1, 2, 3, 4];
            route(i, to, rtp);
        }
    }
    let lossless = w.loss == 0;
    let ok = run(w.now + 100000) { false };
    if lossless { check(w.data_got[0] - before0 == n && w.data_got[1] - before1 == n, "all data arrived"); }
    else { check(w.data_got[0] > before0 && w.data_got[1] > before1, "data arrived"); }
}

// Credentials and candidates exchanged, a dials, b accepts.
fn connect_basic(a_controls: bool) {
    let ua, pa = creds(0);
    let ub, pb = creds(1);
    signal(0, 1);
    signal(1, 0);
    if a_controls {
        webrtc::ice_dial(w.ag[0], ub, pb, w.now);
        webrtc::ice_accept(w.ag[1], ua, pa, w.now);
    } else {
        webrtc::ice_accept(w.ag[0], ub, pb, w.now);
        webrtc::ice_dial(w.ag[1], ua, pa, w.now);
    }
}

fn basic() {
    reset(0);
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1), config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    check(webrtc::ice_state(w.ag[0]) == webrtc::ICE_NEW, "new");
    connect_basic(true);
    check(webrtc::ice_state(w.ag[0]) == webrtc::ICE_CHECKING, "checking");
    let ok = run(w.now + 5000000) { both_up() };
    check(ok, "basic: both connected");
    check(pairs_agree(), "basic: the pairs agree");
    check(webrtc::ice_is_controlling(w.ag[0]) && !webrtc::ice_is_controlling(w.ag[1]), "basic: roles");
    print("basic: ", describe(0), " | ", describe(1), " in ", (w.now - NOW0) / 1000, " ms");
    data_both_ways(5);
    // No end-of-candidates: connected, not completed. With it: completed.
    check(webrtc::ice_state(w.ag[0]) == webrtc::ICE_CONNECTED, "connected without end-of-candidates");
    webrtc::ice_end_of_candidates(w.ag[0]);
    webrtc::ice_end_of_candidates(w.ag[1]);
    let done = run(w.now + 1000000) { webrtc::ice_state(w.ag[0]) == webrtc::ICE_COMPLETED && webrtc::ice_state(w.ag[1]) == webrtc::ICE_COMPLETED };
    check(done, "completed");
    // Consent keeps it up for a minute of nothing else.
    let fell = run(w.now + 60000000) { !both_up() };
    check(!fell && both_up(), "consent keeps it up");
    print("basic: ", webrtc::ice_state_name(webrtc::ice_state(w.ag[0])), " after a minute");

    // A stranger's data is dropped; a request with a wrong password is
    // answered with 401 and changes nothing.
    let stranger = ap("192.0.2.99:9");
    let rtp: u8[4] = [0x80, 0, 0, 0];
    check(webrtc::ice_recv(w.ag[0], 0, stranger, rtp, w.now) == webrtc::ICE_RECV_DROPPED, "a stranger's data");
    // From the peer, something in STUN's range that is not STUN: not data.
    let peer = w.hosts[1];
    let junk: u8[8] = [0x01, 0x01, 0, 0, 1, 2, 3, 4];
    check(webrtc::ice_recv(w.ag[0], 0, peer, junk, w.now) == webrtc::ICE_RECV_DROPPED, "malformed STUN dropped");
    check(webrtc::ice_recv(w.ag[0], 0, peer, rtp, w.now) == webrtc::ICE_RECV_DATA, "the peer's data");
    var bad: u8[>..] = [];
    webrtc::stun_begin(bad, webrtc::STUN_BINDING_REQUEST, webrtc::stun_new_tid());
    webrtc::stun_add(bad, webrtc::STUN_ATTR_USERNAME, "aaaa:bbbb");
    webrtc::stun_add_u32(bad, webrtc::STUN_ATTR_PRIORITY, 1);
    webrtc::stun_add_integrity(bad, "not the password");
    webrtc::stun_add_fingerprint(bad);
    check(webrtc::ice_recv(w.ag[0], 0, stranger, bad, w.now) == webrtc::ICE_RECV_STUN, "a bad request taken");
    let d, base, to = webrtc::ice_poll(w.ag[0], w.now);
    let m, okm = webrtc::stun_decode(d);
    let code, reason, hc = webrtc::stun_error_code(m, d);
    check(okm && m.typ == webrtc::STUN_BINDING_ERROR && code == 401 && webrtc::stun_same_addr_port(to, stranger), "401");
    check(w.ag[0].remotes.len == 1, "no candidate learned from it");
}

fn lossy() {
    reset(25);
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1), config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    connect_basic(false);
    let ok = run(w.now + 20000000) { both_up() };
    check(ok, "lossy: both connected");
    check(pairs_agree(), "lossy: the pairs agree");
    check(!webrtc::ice_is_controlling(w.ag[0]) && webrtc::ice_is_controlling(w.ag[1]), "lossy: roles");
    print("lossy: ", describe(0), " | ", describe(1));
    data_both_ways(20);
}

// Both dial (or both accept): the larger tie-breaker controls.
fn conflict(both_control: bool, ta: u64, tb: u64) {
    reset(0);
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", ta), config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", tb));
    let ua, pa = creds(0);
    let ub, pb = creds(1);
    signal(0, 1);
    signal(1, 0);
    if both_control {
        webrtc::ice_dial(w.ag[0], ub, pb, w.now);
        webrtc::ice_dial(w.ag[1], ua, pa, w.now);
    } else {
        webrtc::ice_accept(w.ag[0], ub, pb, w.now);
        webrtc::ice_accept(w.ag[1], ua, pa, w.now);
    }
    let ok = run(w.now + 10000000) { both_up() };
    check(ok, "conflict: both connected");
    check(pairs_agree(), "conflict: the pairs agree");
    let a_wins = ta > tb;
    check(webrtc::ice_is_controlling(w.ag[0]) == a_wins && webrtc::ice_is_controlling(w.ag[1]) == !a_wins, "conflict: the larger tie-breaker controls");
    print("conflict, both ", if both_control { "controlling" } else { "controlled" }, ": ",
          if webrtc::ice_is_controlling(w.ag[0]) { "a" } else { "b" }, " controls");
}

// b behind a NAT that maps 10.0.0.2:5000 to 198.51.100.20:6000: its host
// candidate is unreachable, a learns its mapped address from its checks
// (remote peer-reflexive), b learns it from a's responses (local
// peer-reflexive).
fn nat() {
    reset(0);
    w.hosts[1] = ap("10.0.0.2:5000");
    w.public[1] = ap("198.51.100.20:6000");
    w.nat[1] = true;
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1), config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    connect_basic(true);
    let ok = run(w.now + 10000000) { both_up() };
    check(ok, "nat: both connected");
    check(pairs_agree(), "nat: the pairs agree");
    let la, ra, oka = webrtc::ice_selected_pair(w.ag[0]);
    let lb, rb, okb = webrtc::ice_selected_pair(w.ag[1]);
    check(ra.typ == webrtc::ICE_PRFLX && lb.typ == webrtc::ICE_PRFLX, "nat: peer-reflexive on both sides");
    check(webrtc::stun_same_addr_port(lb.related, w.hosts[1]), "nat: b's prflx has its base as related address");
    print("nat: ", describe(0), " | ", describe(1));
    data_both_ways(3);
}

// Gathering: b's server-reflexive candidate through its NAT, from the
// STUN server, signalled like any other: a reaches b on it.
fn srflx() {
    reset(0);
    w.hosts[1] = ap("10.0.0.2:5000");
    w.public[1] = ap("198.51.100.20:6000");
    w.nat[1] = true;
    var cb = config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2);
    cb.stun_servers.push(w.stun);
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1), cb);
    webrtc::ice_gather(w.ag[1], w.now);
    check(!webrtc::ice_gathering_complete(w.ag[1]), "gathering");
    let ok = run(w.now + 1000000) { webrtc::ice_gathering_complete(w.ag[1]) };
    check(ok, "srflx: gathering complete");
    var types: u8[>..] = [];
    var n = 0;
    for c in w.ag[1].locals {
        format(types, " ", webrtc::ice_type_name(c.typ), " ", c.addr);
        n++;
    }
    check(n == 2 && w.ag[1].locals[1].typ == webrtc::ICE_SRFLX, "srflx: a server-reflexive candidate");
    check(webrtc::stun_same_addr_port(w.ag[1].locals[1].addr, w.public[1]), "srflx: the mapped address");
    print("srflx: b has", types);
    let s = webrtc::candidate_string(w.ag[1].locals[1]);
    print("srflx: ", s);
    connect_basic(true);
    let up2 = run(w.now + 10000000) { both_up() };
    check(up2 && pairs_agree(), "srflx: connected");
    let la, ra, oka = webrtc::ice_selected_pair(w.ag[0]);
    check(ra.typ == webrtc::ICE_SRFLX, "srflx: a's remote is the srflx candidate");
    print("srflx: ", describe(0), " | ", describe(1));

    // A STUN server that never answers: given up after gather_timeout.
    reset(0);
    w.stun_answers = false;
    var cc = config("cccc", "cccccccccccccccccccccc", 3);
    cc.stun_servers.push(w.stun);
    make(cc, config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    webrtc::ice_gather(w.ag[0], w.now);
    let t0 = w.now;
    let done = run(w.now + 10000000) { webrtc::ice_gathering_complete(w.ag[0]) };
    check(done && w.now - t0 == 5000000, "srflx: given up at 5 s");
    check(w.ag[0].locals.len == 1, "srflx: nothing gathered");
    print("srflx: silent server given up after ", (w.now - t0) / 1000, " ms, ", w.stun_sent[0], " requests");
}

// Trickle: a dials with nothing of b's but its credentials... b's
// candidates come later; b hears a's checks before it has a's
// credentials (it answers, and learns a as peer-reflexive), and is told
// them later.
fn trickle() {
    reset(0);
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1), config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    let ua, pa = creds(0);
    let ub, pb = creds(1);
    webrtc::ice_dial(w.ag[0], ub, pb, w.now);
    let quiet = run(w.now + 300000) { false };
    check(webrtc::ice_state(w.ag[0]) == webrtc::ICE_CHECKING && w.flights.len == 0, "trickle: nothing to check yet");
    signal(1, 0);                          // b's candidates reach a; a's checks reach b
    let heard = run(w.now + 300000) { w.ag[1].remotes.len > 0 };
    check(heard && w.ag[1].remotes[0].typ == webrtc::ICE_PRFLX, "trickle: b learned a from its check");
    check(webrtc::ice_state(w.ag[1]) == webrtc::ICE_NEW, "trickle: b not started");
    webrtc::ice_accept(w.ag[1], ua, pa, w.now);
    signal(0, 1);                          // a's host candidate: the prflx one becomes host
    check(w.ag[1].remotes[0].typ == webrtc::ICE_HOST && w.ag[1].remotes.len == 1, "trickle: prflx replaced by the signalled host");
    let ok = run(w.now + 5000000) { both_up() };
    check(ok && pairs_agree(), "trickle: connected");
    print("trickle: ", describe(0), " | ", describe(1));
}

// The link cut: disconnected after 5 s without a packet, failed when
// consent has not been refreshed for 30 s; restored in between: connected.
fn consent() {
    reset(0);
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1), config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    connect_basic(true);
    check(run(w.now + 5000000) { both_up() }, "consent: connected");
    w.cut = true;
    let t0 = w.now;
    check(run(w.now + 10000000) { webrtc::ice_state(w.ag[0]) == webrtc::ICE_DISCONNECTED }, "consent: disconnected");
    let td = w.now - t0;
    check(td >= 4000000 && td <= 7500000, "consent: disconnected after about 5 s");
    w.cut = false;
    check(run(w.now + 5000000) { both_up() }, "consent: back up");
    print("consent: disconnected, then ", webrtc::ice_state_name(webrtc::ice_state(w.ag[0])));
    let fine = run(w.now + 3000000) { false };     // a consent check or so answered
    w.cut = true;
    let lc = w.ag[0].last_consent;
    check(w.now - lc < 2500000, "consent: refreshed");
    check(run(w.now + 40000000) { webrtc::ice_state(w.ag[0]) == webrtc::ICE_FAILED }, "consent: failed");
    check(w.now - lc == 30000000, "consent: failed 30 s after the last consent");
    let base, to, can = webrtc::ice_route(w.ag[0]);
    check(!can, "consent: no route once failed");
    check(webrtc::ice_next_timeout(w.ag[0]) == 0, "consent: no timers once failed");
    print("consent: ", webrtc::ice_state_name(webrtc::ice_state(w.ag[0])), " with consent lost");
}

// ICE restart: a restarts, both sides get new credentials and
// candidates; the old route works until the new pair is selected.
fn restart() {
    reset(0);
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1), config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    connect_basic(true);
    check(run(w.now + 5000000) { both_up() }, "restart: connected");
    webrtc::ice_restart(w.ag[0], "", "", w.now);
    webrtc::ice_restart(w.ag[1], "", "", w.now);
    let ua, pa = creds(0);
    let ub, pb = creds(1);
    check(ua[..] != "aaaa" && ua.len >= 4 && pa.len >= 22, "restart: new random credentials");
    check(webrtc::ice_state(w.ag[0]) == webrtc::ICE_CHECKING, "restart: checking");
    let base, to, can = webrtc::ice_route(w.ag[0]);
    check(can, "restart: the old route stays");
    // Slow signalling: 20 s later the old route is still there.
    let wait = run(w.now + 20000000) { false };
    let base2, to2, can2 = webrtc::ice_route(w.ag[0]);
    check(can2 && webrtc::ice_state(w.ag[0]) == webrtc::ICE_CHECKING, "restart: the old route for consent_timeout");
    connect_basic(true);
    let ok = run(w.now + 5000000) { both_up() };
    check(ok && pairs_agree(), "restart: connected again");
    print("restart: ", webrtc::ice_state_name(webrtc::ice_state(w.ag[0])), " again, ", describe(0));
    data_both_ways(2);
}

// Nothing reachable. a has the peer's end-of-candidates and a longer
// failed_timeout: it fails when its last pair does, when the check's
// transaction gives up (39.5 s, RFC 8489's). b has no end-of-candidates:
// it fails at failed_timeout (25 s).
fn unreachable() {
    reset(0);
    var ca = config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1);
    ca.failed_timeout = 60000000;
    make(ca, config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    w.cut = true;
    connect_basic(true);
    webrtc::ice_end_of_candidates(w.ag[0]);
    let t0 = w.now;
    check(run(w.now + 60000000) { webrtc::ice_state(w.ag[1]) == webrtc::ICE_FAILED }, "unreachable: b failed");
    let tb = w.now - t0;
    check(run(w.now + 60000000) { webrtc::ice_state(w.ag[0]) == webrtc::ICE_FAILED }, "unreachable: a failed");
    let ta = w.now - t0;
    check(w.ag[0].pairs[0].state == webrtc::ICE_PAIR_FAILED, "unreachable: a's pair failed");
    print("unreachable: b failed after ", tb / 1000, " ms (failed_timeout), a after ", ta / 1000, " ms (every pair failed)");
}

fn strings() {
    let pion = "candidate:1966762134 1 udp 2130706431 192.168.1.7 50000 typ host generation 0";
    let c, ok = webrtc::ice_parse_candidate(pion);
    check(ok && c.typ == webrtc::ICE_HOST && c.priority == 2130706431 && c.addr.port == 50000, "a host candidate");
    print("parsed: ", c);
    let s2 = "a=candidate:842163049 1 UDP 1677729535 203.0.113.5 61000 typ srflx raddr 10.0.0.5 rport 50000 generation 0 ufrag Ab12 network-cost 999";
    let c2, ok2 = webrtc::ice_parse_candidate(s2);
    check(ok2 && c2.typ == webrtc::ICE_SRFLX && c2.transport[..] == "udp" && c2.related.port == 50000 && c2.ufrag[..] == "Ab12", "a srflx candidate");
    print("parsed: ", c2);
    let s3 = "candidate:3 1 udp 2122260223 2001:db8::5 50001 typ host";
    let c3, ok3 = webrtc::ice_parse_candidate(s3);
    check(ok3 && c3.addr.addr.kind == 6, "an IPv6 candidate");
    let back, okb = webrtc::ice_parse_candidate(webrtc::candidate_string(c3));
    check(okb && webrtc::candidate_string(back) == webrtc::candidate_string(c3), "round trip");
    print("parsed: ", c3);
    let tcp, okt = webrtc::ice_parse_candidate("candidate:4 1 tcp 1518280447 192.168.1.7 9 typ host tcptype active");
    check(okt && tcp.transport[..] == "tcp", "a tcp candidate parses");
    var tmp = webrtc::ice_new_agent(webrtc::IceConfig { .. }, NOW0);
    check(!webrtc::ice_add_remote_candidate(tmp, tcp, NOW0), "a tcp candidate is not taken");
    let mdns, okm = webrtc::ice_parse_candidate("candidate:5 1 udp 2122260223 4f1b8c1e-1a2b.local 50002 typ host");
    check(!okm, "an mDNS name is not taken");
    let bad, okx = webrtc::ice_parse_candidate("candidate:1 1 udp 1 1.2.3.4 99999 typ host");
    check(!okx, "a bad port");
    let bad2, oky = webrtc::ice_parse_candidate("candidate:1 1 udp 1 1.2.3.4 9 typ magic");
    check(!oky, "a bad type");
    // Priorities (§5.1.2.1) and pair priorities (§6.1.2.3).
    check(webrtc::ice_priority(webrtc::ICE_HOST, 65535, 1) == 2130706431, "host priority");
    check(webrtc::ice_priority(webrtc::ICE_SRFLX, 65535, 1) == 1694498815, "srflx priority");
    check(webrtc::ice_priority(webrtc::ICE_PRFLX, 65535, 1) == 1862270975, "prflx priority");
    check(webrtc::ice_pair_priority(2130706431, 1694498815) == (1694498815 as u64 << 32) + 2 * 2130706431 + 1, "pair priority");
    check(webrtc::ice_pair_priority(1694498815, 2130706431) == (1694498815 as u64 << 32) + 2 * 2130706431, "pair priority, other way");
    // Fresh credentials: ice-chars, long enough.
    let u, p = webrtc::ice_local_credentials(tmp);
    check(u.len >= 4 && p.len >= 22 && webrtc::ice_is_ice_chars(u) && webrtc::ice_is_ice_chars(p), "random credentials");
}

fn demux() {
    let firsts: u8[9] = [0, 1, 3, 17, 22, 63, 70, 128, 191];
    var kinds: i64[>..] = [];
    for b in firsts { kinds.push(webrtc::demux_kind(b)); }
    check(webrtc::demux_kind(0) == webrtc::DEMUX_STUN && webrtc::demux_kind(22) == webrtc::DEMUX_DTLS
          && webrtc::demux_kind(0x80) == webrtc::DEMUX_RTP && webrtc::demux_kind(200) == webrtc::DEMUX_UNKNOWN
          && webrtc::demux_kind(10) == webrtc::DEMUX_UNKNOWN, "demux");
    print("demux: ", kinds);
}

// --- Over UDP on 127.0.0.1 ------------------------------------------------------------------

fn udp() {
    var a = webrtc::ice_new_agent(webrtc::IceConfig { .. }, webrtc::ice_now());
    var b = webrtc::ice_new_agent(webrtc::IceConfig { .. }, webrtc::ice_now());
    var sa = webrtc::IceSockets { fds: [] };
    var sb = webrtc::IceSockets { fds: [] };
    check(webrtc::ice_bind(a, sa, "127.0.0.1", 0, 0) == 0, "udp: a bound");
    check(webrtc::ice_bind(b, sb, "127.0.0.1", 0, 0) == 0, "udp: b bound");
    let addrs = webrtc::ice_local_addresses(true);
    check(addrs.len >= 1 && webrtc::addr_is_loopback(addrs[addrs.len - 1]), "udp: local addresses");
    loop {
        let c, ok = webrtc::ice_poll_candidate(a);
        if !ok { break; }
        let t = webrtc::ice_add_remote_candidate(b, c, webrtc::ice_now());
    }
    loop {
        let c, ok = webrtc::ice_poll_candidate(b);
        if !ok { break; }
        let t = webrtc::ice_add_remote_candidate(a, c, webrtc::ice_now());
    }
    let ua, pa = webrtc::ice_local_credentials(a);
    let ub, pb = webrtc::ice_local_credentials(b);
    webrtc::ice_dial(a, ub, pb, webrtc::ice_now());
    webrtc::ice_accept(b, ua, pa, webrtc::ice_now());
    var got_a = 0;
    var got_b = 0;
    let deadline = webrtc::ice_now() + 5000000;
    var sent = false;
    while webrtc::ice_now() < deadline && (got_a < 3 || got_b < 3) {
        webrtc::ice_step(sa, a, 5) { d => if d.len == 3 && d[1] == 'a' { got_a++; } };
        webrtc::ice_step(sb, b, 5) { d => if d.len == 3 && d[1] == 'b' { got_b++; } };
        if up(webrtc::ice_state(a)) && up(webrtc::ice_state(b)) {
            // Each sends three datagrams that look like RTP to the other.
            if !sent {
                for k in 3 {
                    let to_b: u8[3] = [0x80, 'b', k as! u8];
                    let to_a: u8[3] = [0x80, 'a', k as! u8];
                    check(webrtc::ice_send(sa, a, to_b) == 3, "udp: a sends");
                    check(webrtc::ice_send(sb, b, to_a) == 3, "udp: b sends");
                }
                sent = true;
            }
        }
    }
    check(got_a == 3 && got_b == 3, "udp: data both ways");
    let la, ra, oka = webrtc::ice_selected_pair(a);
    check(oka && webrtc::addr_is_loopback(la.addr.addr) && webrtc::addr_is_loopback(ra.addr.addr), "udp: a loopback pair");
    print("udp: connected over 127.0.0.1, data both ways");
    webrtc::ice_close_sockets(sa);
    webrtc::ice_close_sockets(sb);
}

// A clock started at 0, which also means "no timer". A driver that
// sleeps until ice_next_timeout must still be woken for a datagram that
// waits to be sent (anser's driver was not: next_timeout gave 0, never).
fn zero_clock() {
    reset(0);
    w.now = 0;
    make(config("aaaa", "aaaaaaaaaaaaaaaaaaaaaa", 1), config("bbbb", "bbbbbbbbbbbbbbbbbbbbbb", 2));
    connect_basic(true);
    check(webrtc::ice_next_timeout(w.ag[0]) != 0, "time 0: a started agent asks to be woken");
    webrtc::ice_on_timeout(w.ag[0], 0);
    let d, base, to = webrtc::ice_poll(w.ag[0], 0);
    check(d.len > 0, "time 0: the first check");
    // B answers the check at time 0: the answer waits in B's queue.
    let got = webrtc::ice_recv(w.ag[1], 0, w.hosts[0], d, 0);
    check(webrtc::ice_next_timeout(w.ag[1]) != 0, "time 0: an answer waiting asks to be woken");
    let ok = run(5000000) { both_up() };
    check(ok, "time 0: both connected");
}

fn main() {
    strings();
    demux();
    zero_clock();
    basic();
    lossy();
    conflict(true, 900, 100);
    conflict(true, 100, 900);
    conflict(false, 900, 100);
    conflict(false, 100, 900);
    nat();
    srflx();
    trickle();
    consent();
    restart();
    unreachable();
    udp();
    print("ice: all checks passed");   // how many varies: consent checks are jittered
}
