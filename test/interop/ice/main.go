// The pion/ice side of the ICE interop test (see run.sh and
// test/interop_ice.goose). It runs a pion agent on 127.0.0.1, UDP ports
// 41000-41099, host candidates only, and exchanges credentials and
// candidates with the Goose agent through files in a directory:
//
//	<dir>/pion.txt   written here:  "ufrag X", "pwd Y", "cand <candidate>"..., "end"
//	<dir>/goose.txt  read here, in the same form
//
// With -controlling pion dials (controlling), else it accepts. Once
// connected it prints the selected pair, sends five datagrams
// "hello from pion N", and waits for three of the Goose side's.
//
//	go run . -dir /tmp/x -controlling
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pion/ice/v4"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "pion: "+format+"\n", args...)
	os.Exit(1)
}

// The other side's file, once it is there and complete.
func readPeer(path string, deadline time.Time) (ufrag, pwd string, cands []string) {
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(path)
		if err == nil && strings.HasSuffix(strings.TrimSpace(string(b)), "end") {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				switch {
				case strings.HasPrefix(line, "ufrag "):
					ufrag = line[6:]
				case strings.HasPrefix(line, "pwd "):
					pwd = line[4:]
				case strings.HasPrefix(line, "cand "):
					cands = append(cands, line[5:])
				}
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	fail("no %s in time", path)
	return
}

func main() {
	dir := flag.String("dir", "", "the directory the two sides exchange files in")
	controlling := flag.Bool("controlling", false, "dial (controlling) rather than accept")
	flag.Parse()
	if *dir == "" {
		fail("-dir is needed")
	}
	deadline := time.Now().Add(30 * time.Second)

	agent, err := ice.NewAgent(&ice.AgentConfig{
		NetworkTypes:     []ice.NetworkType{ice.NetworkTypeUDP4},
		CandidateTypes:   []ice.CandidateType{ice.CandidateTypeHost},
		PortMin:          41000,
		PortMax:          41099,
		IncludeLoopback:  true,
		IPFilter:         func(ip net.IP) bool { return ip.IsLoopback() },
		MulticastDNSMode: ice.MulticastDNSModeDisabled,
	})
	if err != nil {
		fail("NewAgent: %v", err)
	}
	defer agent.Close()

	_ = agent.OnConnectionStateChange(func(s ice.ConnectionState) {
		fmt.Println("pion: state", s.String())
	})

	gathered := make(chan struct{})
	var local []string
	if err := agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			close(gathered)
			return
		}
		local = append(local, "candidate:"+c.Marshal())
	}); err != nil {
		fail("OnCandidate: %v", err)
	}
	if err := agent.GatherCandidates(); err != nil {
		fail("GatherCandidates: %v", err)
	}
	<-gathered

	ufrag, pwd, err := agent.GetLocalUserCredentials()
	if err != nil {
		fail("credentials: %v", err)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "ufrag %s\npwd %s\n", ufrag, pwd)
	for _, c := range local {
		fmt.Fprintf(&sb, "cand %s\n", c)
	}
	sb.WriteString("end\n")
	tmp := filepath.Join(*dir, "pion.tmp")
	if err := os.WriteFile(tmp, []byte(sb.String()), 0o644); err != nil {
		fail("write: %v", err)
	}
	if err := os.Rename(tmp, filepath.Join(*dir, "pion.txt")); err != nil {
		fail("rename: %v", err)
	}

	rufrag, rpwd, rcands := readPeer(filepath.Join(*dir, "goose.txt"), deadline)
	for _, s := range rcands {
		c, err := ice.UnmarshalCandidate(strings.TrimPrefix(s, "candidate:"))
		if err != nil {
			fail("candidate %q: %v", s, err)
		}
		if err := agent.AddRemoteCandidate(c); err != nil {
			fail("AddRemoteCandidate: %v", err)
		}
	}

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	var conn *ice.Conn
	if *controlling {
		conn, err = agent.Dial(ctx, rufrag, rpwd)
	} else {
		conn, err = agent.Accept(ctx, rufrag, rpwd)
	}
	if err != nil {
		fail("connect: %v", err)
	}
	pair, err := agent.GetSelectedCandidatePair()
	if err != nil || pair == nil {
		fail("no selected pair: %v", err)
	}
	fmt.Printf("pion: selected %s %s:%d -> %s %s:%d\n", pair.Local.Type(), pair.Local.Address(), pair.Local.Port(),
		pair.Remote.Type(), pair.Remote.Address(), pair.Remote.Port())

	go func() {
		for i := 0; i < 5; i++ {
			if _, err := conn.Write([]byte(fmt.Sprintf("hello from pion %d", i))); err != nil {
				fmt.Fprintln(os.Stderr, "pion: write:", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	got := 0
	buf := make([]byte, 1500)
	_ = conn.SetReadDeadline(deadline)
	for got < 3 {
		n, err := conn.Read(buf)
		if err != nil {
			fail("read: %v (got %d)", err, got)
		}
		msg := string(buf[:n])
		if strings.HasPrefix(msg, "hello from goose") {
			got++
			fmt.Println("pion: got", msg)
		}
	}
	// Long enough for the Goose side to get the rest of ours.
	time.Sleep(1500 * time.Millisecond)
	fmt.Println("pion: ok")
}
