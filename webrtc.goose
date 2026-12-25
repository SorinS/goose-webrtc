// webrtc: WebRTC for the Goose language, after Go's pion/webrtc: peer
// connections with data channels and media between two peers, both sides.
// Like goose-quic, each protocol is sans-IO (it takes datagrams and the
// time, and gives datagrams and the time it next wants to be woken); the
// caller carries them. webrtc needs no package but goose-crypto;
// webrtc.udp, which carries them over UDP sockets, needs goose-net too.
//
//   webrtc               this module: shared helpers
//   webrtc.addr          IP addresses and ports, as goose-net's (no sockets)
//   webrtc.sdp           SDP (RFC 8866) and JSEP (RFC 9429) offers and answers
//   webrtc.stun          STUN messages (RFC 8489): integrity, fingerprint, client
//                        transactions
//   webrtc.ice           an ICE agent (RFC 8445): candidates, checks, nomination,
//                        trickle, consent, restart; demux_kind (RFC 7983)
//   webrtc.dtls          DTLS 1.2 (RFC 6347) with use_srtp (RFC 5764)
//   webrtc.dtls_record   DTLS records: header, epochs, AEAD protection, the replay window
//   webrtc.dtls_msg      DTLS handshake framing and reassembly, ClientHello, the cookie,
//                        SRTP profiles
//   webrtc.dtls_cert     WebRTC certificates: a self-signed P-256 one, SDP fingerprints
//   webrtc.rtp           RTP and RTCP packets (RFC 3550, 4585, 5104, 8285), and the
//                        Opus, VP8 and H.264 packetizers (RFC 7587, 7741, 6184)
//   webrtc.srtp          SRTP and SRTCP (RFC 3711, 7714), keys from DTLS-SRTP (RFC 5764)
//   webrtc.sctp          SCTP over DTLS (RFC 9260, 8261), partial reliability (RFC 3758),
//                        stream reset (RFC 6525)
//   webrtc.datachannel   data channels and DCEP (RFC 8831, 8832)
//   webrtc.udp           ICE, STUN and DTLS over UDP sockets, on goose-net: for
//                        tests and quick programs; embedders bring their own I/O
//   webrtc.peer          the peer connection: offer/answer, tracks, data channels
//                        (not written yet)
//
// All are in the namespace webrtc.
//
// Times are microseconds from any start, and 0 means none (no timer, never
// woken), so start the clock above 0. The protocols' state is big: hold an
// SctpAssociation (about 3 MB), a DtlsConn (about 350 KB) and an IceAgent
// (about 100 KB) on the heap, in a [>..] array as goose-quic holds its
// connections, not in a stack frame.
//
//   import webrtc from "SorinS/goose-webrtc@v0.1.0";
//   import crypto from "SorinS/goose-crypto@v1.0.0";
//   import webrtc.datachannel;
//
//   import net from "SorinS/goose-net@v1.0.0";      // with webrtc.udp only
//   import webrtc.udp;

namespace webrtc;

import std;
