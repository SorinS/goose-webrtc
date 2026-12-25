// webrtc's protocols need no package but goose-crypto. This program has a
// net/ directory of its own, as goose-wing has (net.tcp, net.udp, ...),
// and imports every protocol module. If one of them needed goose-net, the
// program would have to declare it as net, and Goose would refuse
// `import net.probe;`: "net/probe is both a file of this package (...)
// and the declared package net's module". webrtc.udp, which does need
// goose-net, is the one module left out.

import std;
import webrtc from "..";
import crypto from "SorinS/goose-crypto@v1.0.0";
import webrtc.addr;
import webrtc.sdp;
import webrtc.stun;
import webrtc.ice;
import webrtc.dtls;
import webrtc.dtls_record;
import webrtc.dtls_msg;
import webrtc.dtls_cert;
import webrtc.rtp;
import webrtc.srtp;
import webrtc.sctp;
import webrtc.datachannel;
import net.probe;

fn main() {
    let ap, ok = webrtc::addr_port_parse("[2001:db8::1]:3478");
    assert(ok && probe::probe_answer() == 42);
    print("no goose-net: ", ap);
}
