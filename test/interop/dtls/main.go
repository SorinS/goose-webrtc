// The pion/dtls side of webrtc.dtls's interop test: a DTLS 1.2 client or
// server on 127.0.0.1 as WebRTC uses it (use_srtp, extended master
// secret, certificates both ways, checked by fingerprint), that prints
// the SRTP keying material it exports and echoes or sends a few messages.
// run.py drives it against test/interop_dtls.goose.
//
//	go run . -mode server -port 42001 -suite aes128 -fp-out s.fp -peer-fp c.fp
//	go run . -mode client -port 42001 -suite aes128 -fp-out c.fp -peer-fp s.fp
package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/elliptic"
	"github.com/pion/dtls/v3/pkg/crypto/fingerprint"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
)

func main() {
	mode := flag.String("mode", "server", "client or server")
	port := flag.Int("port", 42001, "UDP port on 127.0.0.1")
	suite := flag.String("suite", "aes128", "aes128, aes256 or chacha")
	group := flag.String("group", "x25519", "x25519, p256 or p384")
	profile := flag.String("srtp", "all", "all, gcm128, gcm256, sha1_80 or sha1_32")
	mtu := flag.Int("mtu", 0, "pion's MTU (0: its default)")
	fpOut := flag.String("fp-out", "", "file to write this side's fingerprint to")
	peerFp := flag.String("peer-fp", "", "file holding the peer's fingerprint")
	msgs := flag.Int("msgs", 3, "messages the client sends, the server echoes")
	flag.Parse()

	cert, err := selfsign.GenerateSelfSigned()
	must(err)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	must(err)
	fp, err := fingerprint.Fingerprint(leaf, crypto.SHA256)
	must(err)
	if *fpOut != "" {
		must(os.WriteFile(*fpOut+".tmp", []byte("sha-256 "+fp+"\n"), 0o644))
		must(os.Rename(*fpOut+".tmp", *fpOut))
	}

	suites := map[string]dtls.CipherSuiteID{
		"aes128": dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		"aes256": dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		"chacha": dtls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	}
	groups := map[string]elliptic.Curve{"x25519": elliptic.X25519, "p256": elliptic.P256, "p384": elliptic.P384}
	profiles := map[string][]dtls.SRTPProtectionProfile{
		"all": {dtls.SRTP_AEAD_AES_128_GCM, dtls.SRTP_AEAD_AES_256_GCM, dtls.SRTP_AES128_CM_HMAC_SHA1_80,
			dtls.SRTP_AES128_CM_HMAC_SHA1_32},
		"gcm128":  {dtls.SRTP_AEAD_AES_128_GCM},
		"gcm256":  {dtls.SRTP_AEAD_AES_256_GCM},
		"sha1_80": {dtls.SRTP_AES128_CM_HMAC_SHA1_80},
		"sha1_32": {dtls.SRTP_AES128_CM_HMAC_SHA1_32},
	}
	s, ok1 := suites[*suite]
	g, ok2 := groups[*group]
	ps, ok3 := profiles[*profile]
	if !ok1 || !ok2 || !ok3 {
		must(errors.New("unknown suite, group or profile"))
	}

	cfg := &dtls.Config{
		Certificates:           []tls.Certificate{cert},
		CipherSuites:           []dtls.CipherSuiteID{s},
		EllipticCurves:         []elliptic.Curve{g},
		SRTPProtectionProfiles: ps,
		ExtendedMasterSecret:   dtls.RequireExtendedMasterSecret,
		ClientAuth:             dtls.RequireAnyClientCert,
		InsecureSkipVerify:     true,
		MTU:                    *mtu,
		// WebRTC's check: the peer's certificate against its SDP fingerprint.
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if *peerFp == "" {
				return nil
			}
			want, err := os.ReadFile(*peerFp)
			if err != nil {
				return err
			}
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			got, err := fingerprint.Fingerprint(c, crypto.SHA256)
			if err != nil {
				return err
			}
			if !strings.EqualFold("sha-256 "+got, strings.TrimSpace(string(want))) {
				return errors.New("fingerprint mismatch")
			}
			fmt.Println("peer fingerprint ok")
			return nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: *port}
	var conn *dtls.Conn
	if *mode == "server" {
		l, err := dtls.Listen("udp", addr, cfg)
		must(err)
		defer l.Close()
		fmt.Println("listening")
		c, err := l.Accept()
		must(err)
		conn = c.(*dtls.Conn)
	} else {
		conn, err = dtls.Dial("udp", addr, cfg)
		must(err)
	}
	must(conn.HandshakeContext(ctx))
	defer conn.Close()

	state, ok := conn.ConnectionState()
	if !ok {
		must(errors.New("no connection state"))
	}
	p, _ := conn.SelectedSRTPProtectionProfile()
	km, err := state.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, keyingLength(p))
	must(err)
	fmt.Printf("suite 0x%04x profile 0x%04x\n", uint16(state.CipherSuiteID), uint16(p))
	fmt.Printf("srtp %s\n", hex.EncodeToString(km))

	buf := make([]byte, 2048)
	if *mode == "server" {
		for i := 0; i < *msgs; i++ {
			must(conn.SetReadDeadline(time.Now().Add(10 * time.Second)))
			n, err := conn.Read(buf)
			must(err)
			fmt.Printf("got %q\n", buf[:n])
			_, err = conn.Write(append([]byte("echo "), buf[:n]...))
			must(err)
		}
		// The peer's close_notify, or a second.
		must(conn.SetReadDeadline(time.Now().Add(time.Second)))
		_, _ = conn.Read(buf)
	} else {
		for i := 0; i < *msgs; i++ {
			_, err := conn.Write([]byte(fmt.Sprintf("ping %d", i)))
			must(err)
			must(conn.SetReadDeadline(time.Now().Add(10 * time.Second)))
			n, err := conn.Read(buf)
			must(err)
			fmt.Printf("got %q\n", buf[:n])
		}
	}
	fmt.Println("done")
}

func keyingLength(p dtls.SRTPProtectionProfile) int {
	switch p {
	case dtls.SRTP_AEAD_AES_128_GCM:
		return 2 * (16 + 12)
	case dtls.SRTP_AEAD_AES_256_GCM:
		return 2 * (32 + 12)
	default:
		return 2 * (16 + 14)
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
