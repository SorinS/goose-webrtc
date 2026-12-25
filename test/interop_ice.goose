// ICE against pion/ice: the Goose agent over UDP on 127.0.0.1 (ports
// 41500-41599), the pion agent (test/interop/ice, ports 41000-41099),
// credentials and candidates exchanged through files in a directory
// both are given. Once connected each side prints its selected pair and
// sends five datagrams; each waits for three of the other's.
//
//   test/interop/ice/run.sh             both roles, pion and Goose controlling
//
// or by hand, the pion side first:
//
//   (cd test/interop/ice && go run . -dir /tmp/x [-controlling]) &
//   goose test/interop_ice.goose -- /tmp/x goose-controls|pion-controls
//
// With a third argument "stun", it first asks stun.l.google.com:19302
// for this machine's server-reflexive address (needs the Internet).

import std;
import os;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v1.0.0";
import net from "SorinS/goose-net@v1.0.0";
import webrtc.stun;
import webrtc.ice;
import webrtc.udp;

fn fail(what: const u8[:]) {
    print("goose: FAIL ", what);
    exit(1);
}

// The STUN server's view of a socket of ours.
fn stun_check() {
    let server, ok = webrtc::stun_server_addr("stun.l.google.com", 19302);
    if !ok { fail("stun.l.google.com does not resolve"); }
    let fd = net::listen_udp("0.0.0.0", 0);
    if fd < 0 { fail("no socket"); }
    let mapped, e = webrtc::stun_binding(fd, server, 5000);
    net::close(fd);
    if e < 0 { fail("no answer from the STUN server"); }
    print("goose: stun.l.google.com sees us as ", mapped);
}

fn main() {
    let args = args();
    if args.len < 3 { fail("usage: interop_ice.goose -- DIR goose-controls|pion-controls [stun]"); }
    let dir = args[1];
    let goose_controls = args[2] == "goose-controls";
    if args.len > 3 && args[3] == "stun" { stun_check(); }

    var a = webrtc::ice_new_agent(webrtc::IceConfig { .. }, webrtc::ice_now());
    var s = webrtc::IceSockets { fds: [] };
    if webrtc::ice_bind(a, s, "127.0.0.1", 41500, 41599) < 0 { fail("no socket in 41500-41599"); }

    // Ours, for pion.
    let ufrag, pwd = webrtc::ice_local_credentials(a);
    var mine: u8[>..] = [];
    format(mine, "ufrag ", ufrag, "\npwd ", pwd, "\n");
    loop {
        let c, ok = webrtc::ice_poll_candidate(a);
        if !ok { break; }
        format(mine, "cand ", webrtc::candidate_string(c), "\n");
    }
    mine.append("end\n");
    if !write_file_atomic(str(dir, "/goose.txt"), mine) { fail("cannot write goose.txt"); }

    // Pion's.
    let deadline = webrtc::ice_now() + 20000000;
    var theirs: u8[>..] = [];
    loop {
        theirs.clear();
        if read_file(str(dir, "/pion.txt"), theirs) && ends_with(trim(theirs), "end") { break; }
        if webrtc::ice_now() > deadline { fail("no pion.txt"); }
        sleep_ms(20);
    }
    var rufrag: u8[..256] = [];
    var rpwd: u8[..256] = [];
    var n_cands = 0;
    for line in split(theirs, '\n') {
        let l = trim(line);
        if starts_with(l, "ufrag ") { rufrag.append(l[6..]); }
        else if starts_with(l, "pwd ") { rpwd.append(l[4..]); }
        else if starts_with(l, "cand ") {
            let c, ok = webrtc::ice_parse_candidate(l[5..]);
            if !ok { fail(str("pion's candidate does not parse: ", l)); }
            if webrtc::ice_add_remote_candidate(a, c, webrtc::ice_now()) { n_cands++; }
        }
    }
    if rufrag.len == 0 || rpwd.len == 0 || n_cands == 0 { fail("pion's credentials or candidates missing"); }
    webrtc::ice_end_of_candidates(a);
    if goose_controls { webrtc::ice_dial(a, rufrag, rpwd, webrtc::ice_now()); }
    else { webrtc::ice_accept(a, rufrag, rpwd, webrtc::ice_now()); }

    var got = 0;
    var sent = 0;
    var next_send: i64 = 0;
    var done_at: i64 = 0;
    var printed = false;
    var last_state = webrtc::ice_state(a);
    print("goose: ", if goose_controls { "controlling" } else { "controlled" }, ", state ", webrtc::ice_state_name(last_state));
    while webrtc::ice_now() < deadline {
        webrtc::ice_step(s, a, 20) { d =>
            if starts_with(d, "hello from pion") {
                got++;
                print("goose: got ", d);
            }
        };
        let st = webrtc::ice_state(a);
        if st != last_state {
            print("goose: state ", webrtc::ice_state_name(st));
            last_state = st;
        }
        if st == webrtc::ICE_FAILED { fail("ICE failed"); }
        if st != webrtc::ICE_CONNECTED && st != webrtc::ICE_COMPLETED { continue; }
        if !printed {
            let l, r, ok = webrtc::ice_selected_pair(a);
            print("goose: selected ", webrtc::ice_type_name(l.typ), " ", l.addr, " -> ", webrtc::ice_type_name(r.typ), " ", r.addr);
            printed = true;
        }
        let now = webrtc::ice_now();
        if sent < 5 && now >= next_send {
            let msg = str("hello from goose ", sent);
            if webrtc::ice_send(s, a, msg) < 0 { fail("send"); }
            sent++;
            next_send = now + 100000;
        }
        if got >= 3 && sent == 5 && done_at == 0 { done_at = now + 1500000; }
        if done_at != 0 && now >= done_at { break; }
    }
    webrtc::ice_close_sockets(s);
    if got < 3 || sent < 5 { fail(str("got ", got, ", sent ", sent)); }
    print("goose: ok");
}
