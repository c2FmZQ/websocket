// Copyright 2026 The Gorilla WebSocket Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package h3test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c2FmZQ/websocket"
	"github.com/quic-go/quic-go/http3"
)

// newH3Server starts an HTTP/3 server on 127.0.0.1 with handler, and
// returns its address and the certificate pool that trusts it.
func newH3Server(t *testing.T, handler http.Handler) (string, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		}),
		Handler: handler,
	}
	go func() { _ = srv.Serve(udpConn) }()
	t.Cleanup(func() {
		srv.Close()
		udpConn.Close()
	})
	return udpConn.LocalAddr().String(), roots
}

// echoHandler echoes every message back.
func echoHandler(upgrader *websocket.Upgrader) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = upgrader.Serve(w, r, nil, func(conn *websocket.Conn) {
			for {
				mt, p, err := conn.ReadMessage()
				if err != nil {
					return
				}
				if err := conn.WriteMessage(mt, p); err != nil {
					return
				}
			}
		})
	})
}

// newH3Dialer returns a dialer that only uses HTTP/3.
func newH3Dialer(t *testing.T, roots *x509.CertPool) *websocket.Dialer {
	t.Helper()
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(func() { tr.Close() })
	return &websocket.Dialer{
		HTTP3Transport:   tr,
		Protocols:        &http.Protocols{},
		HandshakeTimeout: 5 * time.Second,
	}
}

func echo(t *testing.T, ws *websocket.Conn, mt int, data []byte) {
	t.Helper()
	if err := ws.WriteMessage(mt, data); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	gotType, got, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if gotType != mt || !bytes.Equal(got, data) {
		t.Fatalf("ReadMessage = (%d, %d bytes), want (%d, %d bytes)", gotType, len(got), mt, len(data))
	}
}

func TestDialerHTTP3(t *testing.T) {
	for _, compression := range []bool{false, true} {
		name := "no compression"
		if compression {
			name = "compression"
		}
		t.Run(name, func(t *testing.T) {
			addr, roots := newH3Server(t, echoHandler(&websocket.Upgrader{
				Subprotocols:      []string{"h3-ws"},
				EnableCompression: compression,
			}))
			d := newH3Dialer(t, roots)
			d.Subprotocols = []string{"other", "h3-ws"}
			d.EnableCompression = compression

			ws, resp, err := d.Dial("wss://"+addr+"/ws", nil)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer ws.Close()
			if resp.ProtoMajor != 3 {
				t.Errorf("Response Proto = %s, want HTTP/3", resp.Proto)
			}
			if got, want := strings.Contains(resp.Header.Get("Sec-Websocket-Extensions"), "permessage-deflate"), compression; got != want {
				t.Errorf("Compression negotiated = %v, want %v (%q)", got, want, resp.Header.Get("Sec-Websocket-Extensions"))
			}
			if got := ws.Subprotocol(); got != "h3-ws" {
				t.Errorf("Subprotocol = %q, want h3-ws", got)
			}
			if got := ws.RemoteAddr(); got.Network() != "udp" || got.String() != addr {
				t.Errorf("RemoteAddr = %s/%s, want udp/%s", got.Network(), got, addr)
			}

			echo(t, ws, websocket.TextMessage, []byte("hello"))
			large := make([]byte, 1<<20)
			rand.Read(large)
			echo(t, ws, websocket.BinaryMessage, large)

			// Close handshake: the server's echo loop ends and it
			// closes the connection.
			if err := ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second)); err != nil {
				t.Fatalf("WriteControl: %v", err)
			}
			if _, _, err := ws.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
				t.Fatalf("ReadMessage after close = %v, want a normal close", err)
			}
		})
	}
}

func TestDialerHTTP3ReadDeadline(t *testing.T) {
	// The server never sends anything.
	addr, roots := newH3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = (&websocket.Upgrader{}).Serve(w, r, nil, func(conn *websocket.Conn) {
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		})
	}))
	ws, _, err := newH3Dialer(t, roots).Dial("wss://"+addr+"/ws", nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer ws.Close()

	if err := ws.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	start := time.Now()
	_, _, err = ws.ReadMessage()
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("ReadMessage error = %v, want a timeout", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("ReadMessage took %s", d)
	}
}

func TestDialerHTTP3SharedTransport(t *testing.T) {
	// Connections that use the same transport share its QUIC connection.
	// Closing one connection only closes its stream.
	addr, roots := newH3Server(t, echoHandler(&websocket.Upgrader{}))
	d := newH3Dialer(t, roots)

	ws1, _, err := d.Dial("wss://"+addr+"/ws", nil)
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	ws2, _, err := d.Dial("wss://"+addr+"/ws", nil)
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	defer ws2.Close()

	echo(t, ws1, websocket.TextMessage, []byte("one"))
	if err := ws1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	echo(t, ws2, websocket.TextMessage, []byte("two"))

	// The transport can still open new connections.
	ws3, _, err := d.Dial("wss://"+addr+"/ws", nil)
	if err != nil {
		t.Fatalf("Dial 3: %v", err)
	}
	defer ws3.Close()
	echo(t, ws3, websocket.TextMessage, []byte("three"))
}
