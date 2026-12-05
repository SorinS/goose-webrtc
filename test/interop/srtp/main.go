// Command srtpinterop checks webrtc.srtp against pion/srtp v3.
//
//	go run . gen > ../../vectors/srtp/pion.txt
//	go run . packets > ../../vectors/srtp/pion_packets.txt
//	go run . check FILE
//
// gen protects a fixed run of RTP and RTCP packets under each of the four
// DTLS-SRTP profiles with fixed master keys and prints them, the plain
// packet and pion's protected one on each line; test/srtp.goose protects
// and opens them with webrtc.srtp and compares byte for byte. The RTP run
// crosses the sequence number wrap (65530 to 6, one packet sent late from
// before it) and has a packet with CSRCs, a header extension and padding.
//
// packets prints RTP and RTCP packets as pion/rtp and pion/rtcp write
// them, each with a summary of what pion reads back from them, for
// test/rtp.goose to read and summarize the same way and to write back.
// Lines are "rtp|rtcp HEX | SUMMARY".
//
// check reads lines in the same format that test/interop_srtp.goose
// wrote with webrtc.srtp and opens each protected packet with pion,
// comparing it with the plain one.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
)

var profiles = []srtp.ProtectionProfile{
	srtp.ProtectionProfileAes128CmHmacSha1_80,
	srtp.ProtectionProfileAes128CmHmacSha1_32,
	srtp.ProtectionProfileAeadAes128Gcm,
	srtp.ProtectionProfileAeadAes256Gcm,
}

// The master key and salt for a profile: bytes counting up from a start
// that differs per profile.
func masterKeys(p srtp.ProtectionProfile) ([]byte, []byte) {
	kl, _ := p.KeyLen()
	sl, _ := p.SaltLen()
	key := make([]byte, kl)
	salt := make([]byte, sl)
	for i := range key {
		key[i] = byte(int(p)*16 + i)
	}
	for i := range salt {
		salt[i] = byte(0xa0 + int(p) + 3*i)
	}
	return key, salt
}

func payload(n, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(seed*7 + i*13)
	}
	return b
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func rtpPackets() [][]byte {
	var out [][]byte
	seqs := []uint16{65530, 65531, 65532, 65533, 65535, 0, 1, 2, 3, 4, 5, 65534, 6}
	for i, seq := range seqs {
		p := rtp.Packet{Header: rtp.Header{
			Version: 2, PayloadType: 111, SequenceNumber: seq,
			Timestamp: 960 * uint32(i), SSRC: 0x12345678, Marker: i%4 == 0,
		}, Payload: payload(20+11*i, i)}
		if i == 3 {
			p.Header.CSRC = []uint32{0xdeadbeef, 0x01020304}
			must(p.Header.SetExtension(1, []byte{0xaa, 0xbb}))
			must(p.Header.SetExtension(3, []byte{0x01, 0x02, 0x03, 0x04, 0x05}))
		}
		if i == 6 {
			p.Header.Padding = true
			p.Header.PaddingSize = 5
		}
		b, err := p.Marshal()
		must(err)
		out = append(out, b)
	}
	// A second stream.
	for i := 0; i < 3; i++ {
		p := rtp.Packet{Header: rtp.Header{
			Version: 2, PayloadType: 96, SequenceNumber: uint16(100 + i),
			Timestamp: 3000 * uint32(i), SSRC: 0xcafef00d,
		}, Payload: payload(1000, 50+i)}
		b, err := p.Marshal()
		must(err)
		out = append(out, b)
	}
	return out
}

func rtcpPackets() [][]byte {
	var out [][]byte
	for i := 0; i < 3; i++ {
		pkts := []rtcp.Packet{
			&rtcp.SenderReport{
				SSRC: 0x12345678, NTPTime: 0xe1b2c3d4a5b6c7d8 + uint64(i), RTPTime: 1000 + uint32(i),
				PacketCount: 10 + uint32(i), OctetCount: 1000 + uint32(i),
				Reports: []rtcp.ReceptionReport{{
					SSRC: 0xcafef00d, FractionLost: 3, TotalLost: 7, LastSequenceNumber: 0x10005,
					Jitter: 42, LastSenderReport: 0x11223344, Delay: 0x55667788,
				}},
			},
			&rtcp.SourceDescription{Chunks: []rtcp.SourceDescriptionChunk{{
				Source: 0x12345678,
				Items:  []rtcp.SourceDescriptionItem{{Type: rtcp.SDESCNAME, Text: "goose-webrtc"}},
			}}},
		}
		b, err := rtcp.Marshal(pkts)
		must(err)
		out = append(out, b)
	}
	b, err := rtcp.Marshal([]rtcp.Packet{&rtcp.PictureLossIndication{SenderSSRC: 0x0badcafe, MediaSSRC: 0x12345678}})
	must(err)
	out = append(out, b)
	b, err = rtcp.Marshal([]rtcp.Packet{&rtcp.TransportLayerNack{
		SenderSSRC: 0x0badcafe, MediaSSRC: 0x12345678,
		Nacks: []rtcp.NackPair{{PacketID: 65533, LostPackets: 0x0003}},
	}})
	must(err)
	out = append(out, b)
	return out
}

func gen() {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for _, p := range profiles {
		key, salt := masterKeys(p)
		fmt.Fprintf(w, "%04x key %x\n", uint16(p), key)
		fmt.Fprintf(w, "%04x salt %x\n", uint16(p), salt)
		ctx, err := srtp.CreateContext(key, salt, p, srtp.SRTPReplayProtection(64), srtp.SRTCPReplayProtection(64))
		must(err)
		for _, pt := range rtpPackets() {
			ct, err := ctx.EncryptRTP(nil, pt, nil)
			must(err)
			fmt.Fprintf(w, "%04x rtp %x %x\n", uint16(p), pt, ct)
		}
		for _, pt := range rtcpPackets() {
			ct, err := ctx.EncryptRTCP(nil, pt, nil)
			must(err)
			fmt.Fprintf(w, "%04x rtcp %x %x\n", uint16(p), pt, ct)
		}
	}
}

// check opens with pion what webrtc.srtp protected: lines of
// "profile key|salt hex" and "profile rtp|rtcp plain protected", the
// keys before the packets of their profile.
func check(path string) {
	f, err := os.Open(path)
	must(err)
	defer f.Close()
	keys := map[string][]byte{}
	ctxs := map[uint64]*srtp.Context{}
	n, bad := 0, 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		w := strings.Fields(sc.Text())
		if len(w) < 3 {
			continue
		}
		prof, err := strconv.ParseUint(w[0], 16, 16)
		must(err)
		a, err := hex.DecodeString(w[2])
		must(err)
		if w[1] == "key" || w[1] == "salt" {
			keys[w[0]+w[1]] = a
			delete(ctxs, prof)
			continue
		}
		if len(w) < 4 {
			continue
		}
		ctx := ctxs[prof]
		if ctx == nil {
			ctx, err = srtp.CreateContext(keys[w[0]+"key"], keys[w[0]+"salt"], srtp.ProtectionProfile(prof),
				srtp.SRTPReplayProtection(64), srtp.SRTCPReplayProtection(64))
			must(err)
			ctxs[prof] = ctx
		}
		b, err := hex.DecodeString(w[3])
		must(err)
		var got []byte
		if w[1] == "rtp" {
			got, err = ctx.DecryptRTP(nil, b, nil)
		} else {
			got, err = ctx.DecryptRTCP(nil, b, nil)
		}
		n++
		if err != nil || hex.EncodeToString(got) != w[2] {
			bad++
			fmt.Printf("MISMATCH %s %s: %v\n", w[0], w[1], err)
		}
	}
	must(sc.Err())
	fmt.Printf("pion opened %d packets, %d mismatched\n", n, bad)
	if bad > 0 || n == 0 {
		os.Exit(1)
	}
}

func rtpSummary(b []byte) string {
	var p rtp.Packet
	must(p.Unmarshal(b))
	h := p.Header
	var sb strings.Builder
	fmt.Fprintf(&sb, "v=%d p=%t x=%t m=%t pt=%d seq=%d ts=%d ssrc=%08x csrc=[", h.Version, h.Padding,
		h.Extension, h.Marker, h.PayloadType, h.SequenceNumber, h.Timestamp, h.SSRC)
	for i, c := range h.CSRC {
		if i > 0 {
			sb.WriteString(" ")
		}
		fmt.Fprintf(&sb, "%08x", c)
	}
	fmt.Fprintf(&sb, "] profile=%04x ext=[", h.ExtensionProfile)
	if h.Extension {
		for i, id := range h.GetExtensionIDs() {
			if i > 0 {
				sb.WriteString(" ")
			}
			fmt.Fprintf(&sb, "%d:%x", id, h.GetExtension(id))
		}
		if len(h.GetExtensionIDs()) == 0 && h.ExtensionProfile != rtp.ExtensionProfileOneByte &&
			h.ExtensionProfile != rtp.ExtensionProfileTwoByte {
			fmt.Fprintf(&sb, "0:%x", h.GetExtension(0))
		}
	}
	fmt.Fprintf(&sb, "] pad=%d payload=%x", h.PaddingSize, p.Payload)
	return sb.String()
}

func rtpVectors(w *bufio.Writer) {
	emit := func(p rtp.Packet) {
		b, err := p.Marshal()
		must(err)
		fmt.Fprintf(w, "rtp %x | %s\n", b, rtpSummary(b))
	}
	emit(rtp.Packet{Header: rtp.Header{Version: 2, PayloadType: 111, SequenceNumber: 1, Timestamp: 2, SSRC: 3},
		Payload: []byte{0xfc, 0xff, 0xfe}})
	one := rtp.Packet{Header: rtp.Header{Version: 2, Marker: true, PayloadType: 96, SequenceNumber: 27023,
		Timestamp: 3653407706, SSRC: 476325762, CSRC: []uint32{1, 2}}, Payload: []byte{1, 2, 3, 4, 5}}
	must(one.Header.SetExtension(1, []byte{0x30}))
	must(one.Header.SetExtension(5, []byte{0x01, 0x02, 0x03}))
	must(one.Header.SetExtension(14, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00}))
	emit(one)
	two := rtp.Packet{Header: rtp.Header{Version: 2, PayloadType: 97, SequenceNumber: 65535, Timestamp: 0xffffffff,
		SSRC: 0xdeadbeef, Extension: true, ExtensionProfile: rtp.ExtensionProfileTwoByte}, Payload: payload(40, 9)}
	must(two.Header.SetExtension(1, []byte{}))
	must(two.Header.SetExtension(200, payload(20, 3)))
	must(two.Header.SetExtension(16, []byte{0x42}))
	emit(two)
	raw := rtp.Packet{Header: rtp.Header{Version: 2, PayloadType: 0, SequenceNumber: 7, SSRC: 9,
		Extension: true, ExtensionProfile: 0x0001}, Payload: []byte{0x98, 0x36, 0xbe, 0x88, 0x9e}}
	must(raw.Header.SetExtension(0, []byte{0xff, 0xff, 0xff, 0xff}))
	emit(raw)
	padded := rtp.Packet{Header: rtp.Header{Version: 2, Padding: true, PaddingSize: 4, PayloadType: 100,
		SequenceNumber: 300, SSRC: 77}, Payload: payload(13, 1)}
	emit(padded)
}

func rtcpSummary(p rtcp.Packet) string {
	var sb strings.Builder
	reports := func(rs []rtcp.ReceptionReport) {
		sb.WriteString("[")
		for i, r := range rs {
			if i > 0 {
				sb.WriteString(" ")
			}
			fmt.Fprintf(&sb, "%08x/%d/%d/%d/%d/%08x/%08x", r.SSRC, r.FractionLost, r.TotalLost,
				r.LastSequenceNumber, r.Jitter, r.LastSenderReport, r.Delay)
		}
		sb.WriteString("]")
	}
	switch q := p.(type) {
	case *rtcp.SenderReport:
		fmt.Fprintf(&sb, "SR ssrc=%08x ntp=%016x rtp=%d packets=%d octets=%d reports=", q.SSRC, q.NTPTime,
			q.RTPTime, q.PacketCount, q.OctetCount)
		reports(q.Reports)
		fmt.Fprintf(&sb, " ext=%x", q.ProfileExtensions)
	case *rtcp.ReceiverReport:
		fmt.Fprintf(&sb, "RR ssrc=%08x reports=", q.SSRC)
		reports(q.Reports)
		fmt.Fprintf(&sb, " ext=%x", q.ProfileExtensions)
	case *rtcp.SourceDescription:
		sb.WriteString("SDES")
		for _, c := range q.Chunks {
			fmt.Fprintf(&sb, " %08x[", c.Source)
			for i, it := range c.Items {
				if i > 0 {
					sb.WriteString(" ")
				}
				fmt.Fprintf(&sb, "%d=%x", it.Type, it.Text)
			}
			sb.WriteString("]")
		}
	case *rtcp.Goodbye:
		sb.WriteString("BYE [")
		for i, s := range q.Sources {
			if i > 0 {
				sb.WriteString(" ")
			}
			fmt.Fprintf(&sb, "%08x", s)
		}
		fmt.Fprintf(&sb, "] reason=%x", q.Reason)
	case *rtcp.ApplicationDefined:
		fmt.Fprintf(&sb, "APP sub=%d ssrc=%08x name=%x data=%x", q.SubType, q.SSRC, q.Name, q.Data)
	case *rtcp.TransportLayerNack:
		fmt.Fprintf(&sb, "NACK sender=%08x media=%08x [", q.SenderSSRC, q.MediaSSRC)
		for i, n := range q.Nacks {
			if i > 0 {
				sb.WriteString(" ")
			}
			fmt.Fprintf(&sb, "%d/%04x", n.PacketID, uint16(n.LostPackets))
		}
		sb.WriteString("]")
	case *rtcp.PictureLossIndication:
		fmt.Fprintf(&sb, "PLI sender=%08x media=%08x", q.SenderSSRC, q.MediaSSRC)
	case *rtcp.FullIntraRequest:
		fmt.Fprintf(&sb, "FIR sender=%08x media=%08x [", q.SenderSSRC, q.MediaSSRC)
		for i, e := range q.FIR {
			if i > 0 {
				sb.WriteString(" ")
			}
			fmt.Fprintf(&sb, "%08x/%d", e.SSRC, e.SequenceNumber)
		}
		sb.WriteString("]")
	case *rtcp.ReceiverEstimatedMaximumBitrate:
		fmt.Fprintf(&sb, "REMB sender=%08x bitrate=%d [", q.SenderSSRC, uint64(q.Bitrate))
		for i, s := range q.SSRCs {
			if i > 0 {
				sb.WriteString(" ")
			}
			fmt.Fprintf(&sb, "%08x", s)
		}
		sb.WriteString("]")
	case *rtcp.TransportLayerCC:
		fmt.Fprintf(&sb, "TWCC sender=%08x media=%08x base=%d count=%d ref=%d fb=%d statuses=", q.SenderSSRC,
			q.MediaSSRC, q.BaseSequenceNumber, q.PacketStatusCount, q.ReferenceTime, q.FbPktCount)
		n := 0
		for _, c := range q.PacketChunks {
			switch k := c.(type) {
			case *rtcp.RunLengthChunk:
				for j := 0; j < int(k.RunLength) && n < int(q.PacketStatusCount); j++ {
					fmt.Fprintf(&sb, "%d", k.PacketStatusSymbol)
					n++
				}
			case *rtcp.StatusVectorChunk:
				for _, sym := range k.SymbolList {
					if n < int(q.PacketStatusCount) {
						fmt.Fprintf(&sb, "%d", sym)
						n++
					}
				}
			}
		}
		sb.WriteString(" deltas=[")
		for i, d := range q.RecvDeltas {
			if i > 0 {
				sb.WriteString(" ")
			}
			fmt.Fprintf(&sb, "%d", d.Delta)
		}
		sb.WriteString("]")
	case *rtcp.RawPacket:
		fmt.Fprintf(&sb, "RAW pt=%d", (*q)[1])
	default:
		// Types webrtc.rtp keeps as raw bytes (RRR, SLI, XR, ...).
		b, err := p.Marshal()
		must(err)
		fmt.Fprintf(&sb, "RAW pt=%d", b[1])
	}
	return sb.String()
}

func rtcpVectors(w *bufio.Writer) {
	emit := func(pkts ...rtcp.Packet) {
		b, err := rtcp.Marshal(pkts)
		must(err)
		got, err := rtcp.Unmarshal(b)
		must(err)
		var sums []string
		for _, q := range got {
			sums = append(sums, rtcpSummary(q))
		}
		fmt.Fprintf(w, "rtcp %x | %s\n", b, strings.Join(sums, " ; "))
	}
	emitRaw := func(b []byte) {
		got, err := rtcp.Unmarshal(b)
		must(err)
		var sums []string
		for _, q := range got {
			sums = append(sums, rtcpSummary(q))
		}
		fmt.Fprintf(w, "rtcp %x | %s\n", b, strings.Join(sums, " ; "))
	}
	emit(&rtcp.SenderReport{SSRC: 0x902f9e2e, NTPTime: 0xda8bd1fcdddda05a, RTPTime: 0xaaf4edd5, PacketCount: 1,
		OctetCount: 2, Reports: []rtcp.ReceptionReport{{SSRC: 0xbc5e9a40, FractionLost: 0, TotalLost: 0,
			LastSequenceNumber: 0x46e1, Jitter: 273, LastSenderReport: 0x9f36432, Delay: 150137}},
		ProfileExtensions: []byte{0x81, 0xca, 0x00, 0x06}},
		&rtcp.SourceDescription{Chunks: []rtcp.SourceDescriptionChunk{
			{Source: 0x902f9e2e, Items: []rtcp.SourceDescriptionItem{
				{Type: rtcp.SDESCNAME, Text: "{9c00eb92-1afb-9d49-a47d-91f64eee69f5}"}}},
		}})
	emit(&rtcp.ReceiverReport{SSRC: 0x01, Reports: []rtcp.ReceptionReport{
		{SSRC: 2, FractionLost: 9, TotalLost: 0xfffffe, LastSequenceNumber: 0x10203, Jitter: 4, LastSenderReport: 5, Delay: 6},
		{SSRC: 7, FractionLost: 255, TotalLost: 11, LastSequenceNumber: 12, Jitter: 13, LastSenderReport: 14, Delay: 15}}})
	emit(&rtcp.ReceiverReport{SSRC: 0xabcdef01})
	emit(&rtcp.SourceDescription{Chunks: []rtcp.SourceDescriptionChunk{
		{Source: 1, Items: []rtcp.SourceDescriptionItem{{Type: rtcp.SDESCNAME, Text: "a"},
			{Type: rtcp.SDESTool, Text: "goose"}, {Type: rtcp.SDESNote, Text: "xy"}}},
		{Source: 2, Items: []rtcp.SourceDescriptionItem{{Type: rtcp.SDESCNAME, Text: "abc"}}},
	}})
	emit(&rtcp.Goodbye{Sources: []uint32{0x902f9e2e, 0x11}, Reason: "bye bye"})
	emit(&rtcp.Goodbye{Sources: []uint32{0x902f9e2e}})
	emit(&rtcp.ApplicationDefined{SubType: 5, SSRC: 0x4baae1ab, Name: "NAME", Data: []byte{1, 2, 3, 4, 5, 6, 7, 8}})
	emit(&rtcp.TransportLayerNack{SenderSSRC: 0x902f9e2e, MediaSSRC: 0x902f9e2e,
		Nacks: []rtcp.NackPair{{PacketID: 0xaaaa, LostPackets: 0x5555}, {PacketID: 65535, LostPackets: 1}}})
	emit(&rtcp.PictureLossIndication{SenderSSRC: 0x902f9e2e, MediaSSRC: 0x902f9e2e})
	emit(&rtcp.FullIntraRequest{SenderSSRC: 0x0, MediaSSRC: 0x4bc4fcb4,
		FIR: []rtcp.FIREntry{{SSRC: 0x12345678, SequenceNumber: 0x42}, {SSRC: 0x98765432, SequenceNumber: 0x57}}})
	emit(&rtcp.ReceiverEstimatedMaximumBitrate{SenderSSRC: 1, Bitrate: 8927168, SSRCs: []uint32{1215622422}})
	emit(&rtcp.ReceiverEstimatedMaximumBitrate{SenderSSRC: 2, Bitrate: 1000, SSRCs: []uint32{3, 4}})
	tcc := &rtcp.TransportLayerCC{
		Header:     rtcp.Header{Padding: true, Count: rtcp.FormatTCC, Type: rtcp.TypeTransportSpecificFeedback},
		SenderSSRC: 4195875351, MediaSSRC: 1124282272, BaseSequenceNumber: 65530, PacketStatusCount: 20,
		ReferenceTime: 4057090, FbPktCount: 23,
		PacketChunks: []rtcp.PacketStatusChunk{
			&rtcp.RunLengthChunk{Type: rtcp.TypeTCCRunLengthChunk, PacketStatusSymbol: rtcp.TypeTCCPacketReceivedSmallDelta, RunLength: 3},
			&rtcp.StatusVectorChunk{Type: rtcp.TypeTCCStatusVectorChunk, SymbolSize: rtcp.TypeTCCSymbolSizeTwoBit,
				SymbolList: []uint16{0, 2, 1, 0, 1, 2, 1}},
			&rtcp.StatusVectorChunk{Type: rtcp.TypeTCCStatusVectorChunk, SymbolSize: rtcp.TypeTCCSymbolSizeOneBit,
				SymbolList: []uint16{1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0}},
		},
		RecvDeltas: []*rtcp.RecvDelta{
			{Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 250}, {Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 0},
			{Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 63750},
			{Type: rtcp.TypeTCCPacketReceivedLargeDelta, Delta: -8000}, {Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 1000},
			{Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 500}, {Type: rtcp.TypeTCCPacketReceivedLargeDelta, Delta: 8191750},
			{Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 2500},
			{Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 250}, {Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 250},
			{Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 250}, {Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 250},
			{Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 250}, {Type: rtcp.TypeTCCPacketReceivedSmallDelta, Delta: 250},
		},
	}
	// pion leaves the header's length to the caller (its interceptor does this).
	tcc.Header.Length = uint16(tcc.MarshalSize()/4 - 1)
	emit(tcc)
	// Captured packets from pion/rtcp's tests: Chrome's TWCC feedback, a
	// compound of RR, SDES, BYE, PLI and RTPFB, and an unknown type.
	for _, h := range []string{
		"afcd0005fa17fa1743032fa0009900013de8021720019401",
		"afcd00079b74f61f9371dcbc853c000963f916b3d55200309baa6aaa7b010901",
		"81c90007902f9e2ebc5e9a4000000000000046e10000011109f3643200024a79" +
			"81ca000c902f9e2e01267b39633030656239322d316166622d396434392d613437642d3931663634656565363966357d00000000" +
			"81cb0001902f9e2e81ce0002902f9e2e902f9e2e85cd0002902f9e2e902f9e2e80cc00034baae1ab4e414d4541424344",
		"80d00001902f9e2e",
	} {
		b, err := hex.DecodeString(h)
		must(err)
		emitRaw(b)
	}
}

func packets() {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	rtpVectors(w)
	rtcpVectors(w)
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "packets" {
		packets()
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "gen" {
		gen()
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "check" {
		check(os.Args[2])
		return
	}
	fmt.Fprintln(os.Stderr, "usage: srtpinterop gen | check FILE")
	os.Exit(2)
}
