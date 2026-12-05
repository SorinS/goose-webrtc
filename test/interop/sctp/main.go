// sctpinterop: pion/sctp and pion/datachannel over plain UDP on
// 127.0.0.1 (no DTLS: SCTP runs over any datagram transport), the peer of
// test/interop_sctp.goose. Either side may be the SCTP client.
//
//	go run . client|server|client-odd <local-port> <remote-port> [lossy]
//
// Both programs do the same two things. They echo every message on the
// channels the other side opens, until it closes them. And they open
// channels of their own (reliable ordered, reliable unordered, partially
// reliable with no retransmissions; and a pre-negotiated one with id 100,
// which the other side echoes), send text and binary messages on them
// (empty, small, 100 KiB and 200 KiB) and check the echoes, then close
// them. The SCTP client opens even stream ids, the server odd ones, as the
// DTLS roles would decide; client-odd is an SCTP client with odd ids, for
// a run where both sides start the handshake, as WebRTC's peers do (pion's
// webrtc makes both sctp.Client). When its own checks pass and the other
// side's channels are all closed, the side with even ids shuts the
// association down. Exit status 0 means all passed. With lossy (the goose
// side then drops packets both ways), what comes back on the partially
// reliable channel may be fewer messages, each whole and in order.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/datachannel"
	"github.com/pion/logging"
	"github.com/pion/sctp"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "pion: FAIL "+format+"\n", args...)
	os.Exit(1)
}

func logf(format string, args ...any) {
	fmt.Printf("pion: "+format+"\n", args...)
}

// The messages sent on each channel; the echo of each must come back.
func messages() [][]byte {
	big := make([]byte, 100*1024+17)
	for i := range big {
		big[i] = byte(i % 251)
	}
	bigger := make([]byte, 200*1024)
	for i := range bigger {
		bigger[i] = byte(i % 241)
	}
	return [][]byte{[]byte("hello from pion"), {}, {1, 2, 3, 4, 5}, big, bigger, []byte("last")}
}

type result struct {
	label string
	err   error
}

// Sends the messages on a channel (even ones as text) and checks the
// echoes: in order on an ordered channel, as a set on an unordered one.
// lenient: some may never come (a partially reliable channel over loss).
func roundTrip(dc *datachannel.DataChannel, ordered, lenient bool) error {
	msgs := messages()
	var wg sync.WaitGroup
	wg.Add(1)
	var got [][]byte
	var strs []bool
	var rerr error
	go func() {
		defer wg.Done()
		buf := make([]byte, 512*1024)
		for len(got) < len(msgs) {
			if lenient {
				_ = dc.SetReadDeadline(time.Now().Add(4 * time.Second))
			}
			n, isString, err := dc.ReadDataChannel(buf)
			if err != nil && lenient && errors.Is(err, os.ErrDeadlineExceeded) {
				return
			}
			if err != nil {
				rerr = err
				return
			}
			got = append(got, append([]byte{}, buf[:n]...))
			strs = append(strs, isString)
		}
	}()
	for i, m := range msgs {
		if _, err := dc.WriteDataChannel(m, i%2 == 0); err != nil {
			return err
		}
	}
	wg.Wait()
	if rerr != nil {
		return rerr
	}
	if lenient {
		// Each echo whole, and in the order sent.
		next := 0
		for j := range got {
			for next < len(msgs) && !(bytes.Equal(got[j], msgs[next]) && strs[j] == (next%2 == 0)) {
				next++
			}
			if next == len(msgs) {
				return fmt.Errorf("echo %d (%d bytes) not one sent, or out of order", j, len(got[j]))
			}
			next++
		}
		logf("%d of %d echoes back on the partially reliable channel", len(got), len(msgs))
		return nil
	}
	for i, m := range msgs {
		found := false
		for j := range got {
			if (!ordered || j == i) && bytes.Equal(got[j], m) && strs[j] == (i%2 == 0) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("the echo of message %d (%d bytes) missing or wrong", i, len(m))
		}
	}
	return nil
}

// Opens a channel, round-trips the messages, closes it.
func exercise(a *sctp.Association, id uint16, cfg *datachannel.Config, lossy bool, out chan<- result) {
	dc, err := datachannel.Dial(a, id, cfg)
	if err == nil {
		err = roundTrip(dc, cfg.ChannelType&0x80 == 0, lossy && cfg.ChannelType&0x7f != 0)
	}
	if err == nil {
		// Our stream is reset; the echo side resets its own.
		err = dc.Close()
	}
	out <- result{cfg.Label, err}
}

// Echoes every message of a channel the other side opened, until it is
// closed.
func echo(dc *datachannel.DataChannel, done *sync.WaitGroup, counts *sync.Map) {
	defer done.Done()
	buf := make([]byte, 512*1024)
	n := 0
	for {
		k, isString, err := dc.ReadDataChannel(buf)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				logf("echo on %q ended: %v", dc.Config.Label, err)
			}
			counts.Store(dc.Config.Label, n)
			return
		}
		n++
		if _, err := dc.WriteDataChannel(buf[:k], isString); err != nil {
			logf("echo write on %q: %v", dc.Config.Label, err)
		}
	}
}

func main() {
	if len(os.Args) != 4 && len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: sctpinterop client|server|client-odd <local-port> <remote-port> [lossy]")
		os.Exit(2)
	}
	lossy := len(os.Args) == 5 && os.Args[4] == "lossy"
	sctpClient := os.Args[1] != "server"
	isClient := os.Args[1] == "client" // even ids, and it ends the association
	lport, _ := strconv.Atoi(os.Args[2])
	rport, _ := strconv.Atoi(os.Args[3])
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: lport},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: rport})
	if err != nil {
		fail("udp: %v", err)
	}
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelWarn
	cfg := sctp.Config{NetConn: conn, LoggerFactory: lf, MaxMessageSize: 256 * 1024}
	var a *sctp.Association
	if sctpClient {
		a, err = sctp.Client(cfg)
	} else {
		a, err = sctp.Server(cfg)
	}
	if err != nil {
		fail("association: %v", err)
	}
	logf("association up (pion the %s)", os.Args[1])

	// The other side's channels are echoed.
	var echoes sync.WaitGroup
	var counts sync.Map
	var accepted atomic.Int32
	ended := make(chan struct{})
	neg, err := datachannel.Dial(a, 100, &datachannel.Config{Negotiated: true, Label: "negotiated", LoggerFactory: lf})
	if err != nil {
		fail("negotiated: %v", err)
	}
	go func() {
		defer close(ended)
		for {
			dc, err := datachannel.Accept(a, &datachannel.Config{LoggerFactory: lf}, neg)
			if err != nil {
				return
			}
			if dc == neg {
				continue
			}
			logf("accepted %q (protocol %q) type 0x%02x reliability %d on stream %d", dc.Config.Label, dc.Config.Protocol,
				byte(dc.Config.ChannelType), dc.Config.ReliabilityParameter, dc.StreamIdentifier())
			echoes.Add(1)
			accepted.Add(1)
			go echo(dc, &echoes, &counts)
		}
	}()

	// Our own channels, and the pre-negotiated one.
	base := uint16(1)
	if isClient {
		base = 0
	}
	results := make(chan result, 4)
	go exercise(a, base, &datachannel.Config{ChannelType: datachannel.ChannelTypeReliable, Label: "pion-reliable",
		Protocol: "echo", LoggerFactory: lf}, lossy, results)
	go exercise(a, base+2, &datachannel.Config{ChannelType: datachannel.ChannelTypeReliableUnordered,
		Label: "pion-unordered", LoggerFactory: lf}, lossy, results)
	go exercise(a, base+4, &datachannel.Config{ChannelType: datachannel.ChannelTypePartialReliableRexmit,
		ReliabilityParameter: 0, Label: "pion-rexmit", LoggerFactory: lf}, lossy, results)
	if isClient {
		go func() {
			msg := []byte("on the pre-negotiated channel")
			buf := make([]byte, 1024)
			_, err := neg.WriteDataChannel(msg, true)
			if err == nil {
				var n int
				n, _, err = neg.ReadDataChannel(buf)
				if err == nil && !bytes.Equal(buf[:n], msg) {
					err = fmt.Errorf("echo %q", buf[:n])
				}
			}
			results <- result{"negotiated", err}
		}()
	} else {
		go func() {
			buf := make([]byte, 1024)
			for {
				n, isString, err := neg.ReadDataChannel(buf)
				if err != nil {
					return
				}
				if _, err := neg.WriteDataChannel(buf[:n], isString); err != nil {
					return
				}
			}
		}()
	}
	want := 3
	if isClient {
		want = 4
	}
	deadline := time.After(120 * time.Second)
	for i := 0; i < want; i++ {
		select {
		case r := <-results:
			if r.err != nil {
				fail("%s: %v", r.label, r.err)
			}
			logf("%s: every echo back", r.label)
		case <-deadline:
			fail("timed out on our channels")
		}
	}
	// The other side's channels, until it closed them all.
	waited := make(chan struct{})
	go func() {
		for accepted.Load() < 3 {
			time.Sleep(10 * time.Millisecond)
		}
		echoes.Wait()
		close(waited)
	}()
	select {
	case <-waited:
	case <-deadline:
		fail("timed out waiting for the other side's channels")
	}
	counts.Range(func(k, v any) bool {
		logf("echoed %d messages on %q, then it was closed", v, k)
		return true
	})
	if isClient {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.Shutdown(ctx); err != nil {
			fail("shutdown: %v", err)
		}
		logf("association shut down")
	} else {
		select {
		case <-ended:
			logf("association shut down by the other side")
		case <-time.After(15 * time.Second):
			fail("the other side did not shut down")
		}
	}
	logf("ok")
}
