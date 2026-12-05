// webrtc: WebRTC for the Goose language, after Go's pion/webrtc: peer
// connections with data channels and media between two peers, both sides.
// Like goose-quic, each protocol is sans-IO (it takes datagrams and the
// time, and gives datagrams and the time it next wants to be woken); a
// driver carries them over UDP.
//
//   webrtc               this module: shared helpers
//   webrtc.sdp           SDP (RFC 8866) and JSEP (RFC 9429) offers and answers
//   webrtc.stun          STUN messages (RFC 8489): integrity, fingerprint, client
//                        transactions, Binding over UDP
//   webrtc.ice           an ICE agent (RFC 8445): candidates, checks, nomination,
//                        trickle, consent, restart; demux_kind (RFC 7983); a UDP driver
//   webrtc.dtls          DTLS 1.2 (RFC 6347) with use_srtp (RFC 5764)
//   webrtc.dtls_record   DTLS records: header, epochs, AEAD protection, the replay window
//   webrtc.dtls_msg      DTLS handshake framing and reassembly, ClientHello, the cookie,
//                        SRTP profiles
//   webrtc.dtls_cert     WebRTC certificates: a self-signed P-256 one, SDP fingerprints
//   webrtc.dtls_udp      a DtlsConn over a UDP socket (dial, accept, step)
//   webrtc.rtp           RTP and RTCP packets (RFC 3550, 4585, 5104, 8285), and the
//                        Opus, VP8 and H.264 packetizers (RFC 7587, 7741, 6184)
//   webrtc.srtp          SRTP and SRTCP (RFC 3711, 7714), keys from DTLS-SRTP (RFC 5764)
//   webrtc.sctp          SCTP over DTLS (RFC 9260, 8261), partial reliability (RFC 3758),
//                        stream reset (RFC 6525)
//   webrtc.datachannel   data channels and DCEP (RFC 8831, 8832)
//   webrtc.peer          the peer connection: offer/answer, tracks, data channels
//
// All are in the namespace webrtc.
//
//   import webrtc from "SorinS/goose-webrtc@v0.9.8";
//   import crypto from "SorinS/goose-crypto@v0.9.8";
//   import net from "SorinS/goose-net@v0.9.8";
//   import webrtc.peer;

namespace webrtc;

import std;
