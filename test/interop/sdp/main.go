// Interop between webrtc.sdp and pion: pion parses what the Goose side
// writes and answers its offer; the Goose side parses what pion writes
// and answers pion's offer, which pion then takes as its remote
// description.
//
//	go run . gen ../../vectors/sdp        pion's offers and answer, as test vectors
//	go run . run GOOSE ../..              the interop, with the compiler GOOSE and test/
//
// Host candidates are rewritten to 192.0.2.1 (RFC 5737), so no local
// address reaches the vectors; and pion gathers on loopback only, so the
// test opens no socket on a public address (a test box may kill a process
// that does).
package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/sdp/v3"
	"github.com/pion/webrtc/v4"
)

func check(err error, what string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", what, err)
		os.Exit(1)
	}
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "FAIL "+format+"\n", a...)
	os.Exit(1)
}

func newPC() *webrtc.PeerConnection {
	se := webrtc.SettingEngine{}
	se.SetNAT1To1IPs([]string{"192.0.2.1"}, webrtc.ICECandidateTypeHost)
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	se.SetIncludeLoopbackCandidate(true)
	se.SetIPFilter(func(ip net.IP) bool { return ip.IsLoopback() })
	m := &webrtc.MediaEngine{}
	check(m.RegisterDefaultCodecs(), "codecs")
	api := webrtc.NewAPI(webrtc.WithSettingEngine(se), webrtc.WithMediaEngine(m))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	check(err, "new peer connection")
	return pc
}

func addTracks(pc *webrtc.PeerConnection) {
	a, err := webrtc.NewTrackLocalStaticSample(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus}, "pion-audio", "pion-stream")
	check(err, "audio track")
	_, err = pc.AddTrack(a)
	check(err, "add audio")
	v, err := webrtc.NewTrackLocalStaticSample(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "pion-video", "pion-stream")
	check(err, "video track")
	_, err = pc.AddTrack(v)
	check(err, "add video")
}

// The local description once gathering is done, so it has the candidates.
func gathered(pc *webrtc.PeerConnection, d webrtc.SessionDescription) string {
	done := webrtc.GatheringCompletePromise(pc)
	check(pc.SetLocalDescription(d), "set local description")
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		fail("gathering timed out")
	}
	s := pc.LocalDescription().SDP
	for _, l := range strings.Split(s, "\r\n") {
		if strings.HasPrefix(l, "a=candidate:") && !strings.Contains(l, " 192.0.2.1 ") {
			fail("a candidate with a local address: %s", l)
		}
	}
	return s
}

// pion's offer: a data channel, then audio and video with tracks.
func pionOffer(pc *webrtc.PeerConnection, media bool) string {
	_, err := pc.CreateDataChannel("data", nil)
	check(err, "data channel")
	if media {
		addTracks(pc)
	}
	o, err := pc.CreateOffer(nil)
	check(err, "create offer")
	return gathered(pc, o)
}

func pionAnswer(pc *webrtc.PeerConnection, offer string, media bool) string {
	check(pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}), "set remote offer")
	if media {
		addTracks(pc)
	}
	a, err := pc.CreateAnswer(nil)
	check(err, "create answer")
	return gathered(pc, a)
}

func gen(dir string) {
	check(os.MkdirAll(dir, 0o755), "mkdir")
	write := func(name, s string) {
		check(os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644), name)
		fmt.Println("wrote", filepath.Join(dir, name))
	}
	a, b := newPC(), newPC()
	offer := pionOffer(a, true)
	write("pion_offer.sdp", offer)
	write("pion_answer.sdp", pionAnswer(b, offer, true))
	c := newPC()
	write("pion_datachannel_offer.sdp", pionOffer(c, false))
}

func goose(compiler, testDir string, args ...string) string {
	cmd := exec.Command(compiler, append([]string{"interop_sdp.goose", "--"}, args...)...)
	cmd.Dir = testDir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		fail("goose %v: %v\n%s", args, err, errb.String())
	}
	fmt.Print(errb.String())
	return out.String()
}

func parse(s, what string) *sdp.SessionDescription {
	d := &sdp.SessionDescription{}
	check(d.UnmarshalString(s), "pion parses "+what)
	return d
}

func run(compiler, testDir string) {
	tmp, err := os.MkdirTemp("", "sdp-interop")
	check(err, "temp dir")
	defer os.RemoveAll(tmp)

	// 1. The Goose offer: pion parses it and answers it.
	offer := goose(compiler, testDir, "offer")
	d := parse(offer, "the Goose offer")
	if len(d.MediaDescriptions) != 3 {
		fail("the Goose offer has %d sections", len(d.MediaDescriptions))
	}
	b := newPC()
	b.OnDataChannel(func(*webrtc.DataChannel) {})
	answer := pionAnswer(b, offer, true)
	ad := parse(answer, "pion's answer")
	for i, m := range ad.MediaDescriptions {
		if m.MediaName.Port.Value == 0 {
			fail("pion rejected section %d of the Goose offer:\n%s", i, answer)
		}
	}
	fmt.Println("ok    pion answers the Goose offer: data channel, audio, video accepted")
	path := filepath.Join(tmp, "pion_answer.sdp")
	check(os.WriteFile(path, []byte(answer), 0o644), "write")
	goose(compiler, testDir, "parse", path)
	fmt.Println("ok    the Goose side parses pion's answer and writes it back unchanged")

	// 2. pion's offer: the Goose side answers it, pion takes the answer.
	a := newPC()
	po := pionOffer(a, true)
	path = filepath.Join(tmp, "pion_offer.sdp")
	check(os.WriteFile(path, []byte(po), 0o644), "write")
	ga := goose(compiler, testDir, "answer", path)
	gd := parse(ga, "the Goose answer")
	for i, m := range gd.MediaDescriptions {
		if m.MediaName.Port.Value == 0 {
			fail("the Goose side rejected section %d of pion's offer:\n%s", i, ga)
		}
	}
	check(a.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: ga}), "pion takes the Goose answer")
	for _, t := range a.GetTransceivers() {
		if len(t.Sender().GetParameters().Codecs) == 0 {
			fail("no codec negotiated for the %s transceiver", t.Kind())
		}
	}
	fmt.Println("ok    pion takes the Goose answer to its offer as its remote description")
	check(a.Close(), "close")
	check(b.Close(), "close")
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "gen" {
		gen(os.Args[2])
	} else if len(os.Args) == 4 && os.Args[1] == "run" {
		run(os.Args[2], os.Args[3])
	} else {
		fmt.Fprintln(os.Stderr, "usage: gen DIR | run GOOSE TESTDIR")
		os.Exit(2)
	}
}
