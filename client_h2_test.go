// Copyright 2026 The Gorilla WebSocket Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package websocket

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// h2ClientSupported reports whether this build's HTTP/2 client can send
// Extended CONNECT requests. It dials through Dialer over a net.Pipe to a fake
// HTTP/2 peer that advertises SETTINGS_ENABLE_CONNECT_PROTOCOL and reports
// whether the peer received the request HEADERS.
var h2ClientSupported = sync.OnceValues(func() (bool, error) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	sawHeaders := make(chan struct{})
	go func() {
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(server, preface); err != nil {
			return
		}
		fr := http2.NewFramer(nil, server)
		var once sync.Once
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if _, ok := f.(*http2.HeadersFrame); ok {
				once.Do(func() { close(sawHeaders) })
			}
		}
	}()
	go func() {
		_ = http2.NewFramer(server, nil).WriteSettings(http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d := Dialer{
		Protocols: newProtocols(false, false, true),
		NetDialContext: func(context.Context, string, string) (net.Conn, error) {
			return client, nil
		},
	}
	errc := make(chan error, 1)
	go func() {
		c, _, err := d.DialContext(ctx, "ws://probe.invalid/", nil)
		if c != nil {
			c.Close()
		}
		errc <- err
	}()
	select {
	case <-sawHeaders:
		return true, nil
	case err := <-errc:
		if errors.Is(err, ErrHTTP2ExtendedConnectUnavailable) {
			return false, nil
		}
		return false, fmt.Errorf("unexpected probe result: %v", err)
	}
})

func skipIfNoH2Client(t *testing.T) {
	t.Helper()
	ok, err := h2ClientSupported()
	if err != nil {
		t.Fatalf("probing HTTP/2 client support: %v", err)
	}
	if !ok {
		t.Skip("HTTP/2 Extended CONNECT client unavailable; on Go 1.27 run with -tags http2legacy")
	}
}

func newProtocols(h1, h2, h2c bool) *http.Protocols {
	var p http.Protocols
	p.SetHTTP1(h1)
	p.SetHTTP2(h2)
	p.SetUnencryptedHTTP2(h2c)
	return &p
}

func newH2EchoServer(t *testing.T, upgrader Upgrader, handler http.Handler) *httptest.Server {
	t.Helper()
	if handler == nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			respHdr := http.Header{"X-Server-Proto": {r.Proto}}
			http.SetCookie(&headerWriter{respHdr}, &http.Cookie{Name: "srv", Value: "ok", Path: "/"})
			_ = upgrader.Serve(w, r, respHdr, func(c *Conn) {
				for {
					mt, p, err := c.ReadMessage()
					if err != nil {
						return
					}
					if err := c.WriteMessage(mt, p); err != nil {
						return
					}
				}
			})
		})
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

type headerWriter struct{ h http.Header }

func (w *headerWriter) Header() http.Header         { return w.h }
func (w *headerWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *headerWriter) WriteHeader(int)             {}

func TestClientH2EndToEnd(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	var gotHost, gotCustom, gotCookie string
	var serverCloseCode atomic.Int32
	upgrader := Upgrader{
		Subprotocols:      []string{"chat.v2", "chat.v1"},
		EnableCompression: true,
		CheckOrigin:       func(r *http.Request) bool { return true },
	}
	srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotCustom = r.Header.Get("X-Client-Header")
		if c, err := r.Cookie("cli"); err == nil {
			gotCookie = c.Value
		}
		respHdr := http.Header{
			"X-Server-Proto": {r.Proto},
			"Set-Cookie":     {"srv=from-server; Path=/"},
		}
		_ = upgrader.Serve(w, r, respHdr, func(c *Conn) {
			for {
				mt, p, err := c.ReadMessage()
				if err != nil {
					var ce *CloseError
					if errors.As(err, &ce) {
						serverCloseCode.Store(int32(ce.Code))
					}
					return
				}
				if err := c.WriteMessage(mt, p); err != nil {
					return
				}
			}
		})
	}))

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: "cli", Value: "from-jar"}})

	var gotFirstByte atomic.Bool
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotFirstResponseByte: func() { gotFirstByte.Store(true) },
	})

	d := Dialer{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		Subprotocols:      []string{"chat.v1", "chat.v3"},
		EnableCompression: true,
		Jar:               jar,
		HandshakeTimeout:  5 * time.Second,
		Protocols:         newProtocols(true, true, false),
	}
	wsURL := "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws?q=1"
	reqHdr := http.Header{
		"X-Client-Header": {"hello"},
		"Host":            {"override.example"},
	}
	c, resp, err := d.DialContext(ctx, wsURL, reqHdr)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()

	if resp.ProtoMajor != 2 {
		t.Fatalf("resp.ProtoMajor = %d, want 2", resp.ProtoMajor)
	}
	if !gotFirstByte.Load() {
		t.Error("expected httptrace.GotFirstResponseByte to be called")
	}
	if c.Subprotocol() != "chat.v1" {
		t.Fatalf("Subprotocol = %q, want chat.v1", c.Subprotocol())
	}
	if gotHost != "override.example" || gotCustom != "hello" || gotCookie != "from-jar" {
		t.Fatalf("server saw host=%q custom=%q cookie=%q", gotHost, gotCustom, gotCookie)
	}
	if c.LocalAddr() == nil || c.RemoteAddr() == nil {
		t.Fatalf("LocalAddr=%v RemoteAddr=%v", c.LocalAddr(), c.RemoteAddr())
	}
	// Verify server Set-Cookie was recorded in Jar.
	var foundSrvCookie bool
	for _, ck := range jar.Cookies(u) {
		if ck.Name == "srv" && ck.Value == "from-server" {
			foundSrvCookie = true
		}
	}
	if !foundSrvCookie {
		t.Fatalf("expected srv cookie in jar, got %v", jar.Cookies(u))
	}
	// Closing resp.Body must not break the live WebSocket connection.
	_ = resp.Body.Close()

	// Round-trip small text message and large binary message (>256 KiB to exercise flow control).
	for _, tc := range []struct {
		mt      int
		payload []byte
	}{
		{TextMessage, []byte("hello over http/2")},
		{BinaryMessage, bytes.Repeat([]byte("0123456789abcdef"), 20000)}, // 320 KiB
	} {
		if err := c.WriteMessage(tc.mt, tc.payload); err != nil {
			t.Fatalf("WriteMessage(len=%d): %v", len(tc.payload), err)
		}
		mt, got, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(len=%d): %v", len(tc.payload), err)
		}
		if mt != tc.mt || !bytes.Equal(got, tc.payload) {
			t.Fatalf("echo mismatch: mt=%d len=%d want mt=%d len=%d", mt, len(got), tc.mt, len(tc.payload))
		}
	}

	// Send Close frame immediately followed by c.Close() and verify server receives the Close frame.
	if err := c.WriteMessage(CloseMessage, FormatCloseMessage(CloseNormalClosure, "bye")); err != nil {
		t.Fatalf("WriteMessage(Close): %v", err)
	}
	_ = c.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if serverCloseCode.Load() == CloseNormalClosure {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := serverCloseCode.Load(); got != CloseNormalClosure {
		t.Fatalf("serverCloseCode = %d, want %d", got, CloseNormalClosure)
	}
}

func TestClientH2ForceHTTP1(t *testing.T) {
	if reexecWithH2XConnect(t) {
		return
	}
	var gotProtoMajor atomic.Int32
	var gotMethod atomic.Value
	upgrader := Upgrader{}
	srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProtoMajor.Store(int32(r.ProtoMajor))
		gotMethod.Store(r.Method)
		_ = upgrader.Serve(w, r, nil, func(c *Conn) {
			mt, p, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(mt, p)
			}
		})
	}))

	for _, tc := range []struct {
		name      string
		protocols *http.Protocols
	}{
		{"nil_protocols_default", nil},
		{"http1_only", newProtocols(true, false, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := Dialer{
				// Include "h2" in TLSClientConfig.NextProtos to verify HTTP/1.1 is used anyway.
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true,
					NextProtos:         []string{"h2", "http/1.1"},
				},
				Protocols: tc.protocols,
			}
			c, resp, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer c.Close()

			if resp.ProtoMajor != 1 || gotProtoMajor.Load() != 1 || gotMethod.Load() != http.MethodGet {
				t.Fatalf("got resp.ProtoMajor=%d serverProto=%d method=%v, want HTTP/1.1 GET", resp.ProtoMajor, gotProtoMajor.Load(), gotMethod.Load())
			}
			if err := c.WriteMessage(TextMessage, []byte("hi")); err != nil {
				t.Fatal(err)
			}
			if _, got, err := c.ReadMessage(); err != nil || string(got) != "hi" {
				t.Fatalf("ReadMessage = (%q, %v)", got, err)
			}
		})
	}
}

func TestClientH2FallbackWhenExtendedConnectDisabled(t *testing.T) {
	skipIfNoH2Client(t)
	// This test runs in the parent process where GODEBUG=http2xconnect=1 is NOT set,
	// so the net/http HTTP/2 server does NOT advertise SETTINGS_ENABLE_CONNECT_PROTOCOL.
	for _, part := range strings.Split(os.Getenv("GODEBUG"), ",") {
		if strings.TrimSpace(part) == "http2xconnect=1" {
			t.Skip("GODEBUG=http2xconnect=1 is already set in environment")
		}
	}

	var attempts atomic.Int32
	upgrader := Upgrader{}
	srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		_ = upgrader.Serve(w, r, nil, func(c *Conn) {
			mt, p, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(mt, p)
			}
		})
	}))

	d := Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		HandshakeTimeout: 5 * time.Second,
		Protocols:        newProtocols(true, true, false),
	}
	c, resp, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()

	if resp.ProtoMajor != 1 {
		t.Fatalf("resp.ProtoMajor = %d, want 1 after fallback", resp.ProtoMajor)
	}
	if attempts.Load() != 1 {
		t.Fatalf("server handler calls = %d, want 1 (Extended CONNECT should fail at SETTINGS before hitting handler)", attempts.Load())
	}
	if err := c.WriteMessage(TextMessage, []byte("fallback-ok")); err != nil {
		t.Fatal(err)
	}
	if _, got, err := c.ReadMessage(); err != nil || string(got) != "fallback-ok" {
		t.Fatalf("ReadMessage = (%q, %v)", got, err)
	}

	// HTTP/2-only must NOT fall back.
	dH2Only := Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		Protocols:        newProtocols(false, true, false),
		HandshakeTimeout: 5 * time.Second,
	}
	c2, _, err := dH2Only.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
	if err == nil {
		c2.Close()
		t.Fatal("expected HTTP/2-only dial to fail when server lacks Extended CONNECT")
	}
	if attempts.Load() != 1 {
		t.Fatalf("server handler calls = %d, want 1 (HTTP/2-only must not fall back)", attempts.Load())
	}
}

func TestClientH2FallbackOn405(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	var connectSeen, getSeen atomic.Int32
	upgrader := Upgrader{}
	mux := http.NewServeMux()
	// Register GET /ws only; CONNECT /ws returns 405 Method Not Allowed.
	mux.HandleFunc("GET /ws", func(w http.ResponseWriter, r *http.Request) {
		getSeen.Add(1)
		_ = upgrader.Serve(w, r, nil, func(c *Conn) {
			mt, p, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(mt, p)
			}
		})
	})
	srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectSeen.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "from405", Value: "bad", Path: "/"})
		}
		mux.ServeHTTP(w, r)
	}))

	jar, _ := cookiejar.New(nil)
	d := Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		Jar:              jar,
		HandshakeTimeout: 5 * time.Second,
		Protocols:        newProtocols(true, true, false),
	}
	wsURL := "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws"
	c, resp, err := d.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()

	if resp.ProtoMajor != 1 {
		t.Fatalf("resp.ProtoMajor = %d, want 1 after 405 fallback", resp.ProtoMajor)
	}
	if connectSeen.Load() != 1 {
		t.Fatalf("connectSeen = %d, want 1", connectSeen.Load())
	}
	if getSeen.Load() != 1 {
		t.Fatalf("getSeen = %d, want 1", getSeen.Load())
	}
	// Ensure cookies from the discarded 405 response were NOT stored in Jar.
	u, _ := url.Parse(srv.URL)
	for _, ck := range jar.Cookies(u) {
		if ck.Name == "from405" {
			t.Fatalf("unexpected cookie from discarded 405 response in jar: %v", ck)
		}
	}

	if err := c.WriteMessage(TextMessage, []byte("after-405")); err != nil {
		t.Fatal(err)
	}
	if _, got, err := c.ReadMessage(); err != nil || string(got) != "after-405" {
		t.Fatalf("ReadMessage = (%q, %v)", got, err)
	}

	// With HTTP/2-only, 405 must NOT fall back.
	dH2Only := Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		Protocols:       newProtocols(false, true, false),
	}
	c2, resp2, err := dH2Only.Dial(wsURL, nil)
	if !errors.Is(err, ErrBadHandshake) {
		if c2 != nil {
			c2.Close()
		}
		t.Fatalf("HTTP/2-only on 405: err = %v, want ErrBadHandshake", err)
	}
	if resp2 == nil || resp2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("HTTP/2-only on 405: resp = %+v, want 405", resp2)
	}
	if getSeen.Load() != 1 {
		t.Fatalf("getSeen = %d, want 1 (HTTP/2-only must not fall back)", getSeen.Load())
	}
}

func TestClientH2Non405ErrorDoesNotFallback(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	var calls atomic.Int32
	srv := newH2EchoServer(t, Upgrader{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Reason", "denied")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "forbidden-body")
	}))

	d := Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		Protocols:       newProtocols(true, true, false),
	}
	c, resp, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
	if !errors.Is(err, ErrBadHandshake) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("Dial err = %v, want ErrBadHandshake", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("server calls = %d, want 1 (must not fallback on 403)", calls.Load())
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden || resp.ProtoMajor != 2 {
		t.Fatalf("resp = %+v, want HTTP/2 403", resp)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "forbidden-body" {
		t.Fatalf("body = %q, want forbidden-body", body)
	}
}

func TestClientH2C(t *testing.T) {
	if reexecWithH2XConnect(t) {
		return
	}

	upgrader := Upgrader{}
	var serverProtos http.Protocols
	serverProtos.SetHTTP1(true)
	serverProtos.SetUnencryptedHTTP2(true)

	h2cHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/get-only" && r.Method == http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = upgrader.Serve(w, r, nil, func(c *Conn) {
			mt, p, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(mt, p)
			}
		})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:   h2cHandler,
		Protocols: &serverProtos,
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	wsBase := "ws://" + ln.Addr().String()

	t.Run("default_ws_uses_http1", func(t *testing.T) {
		var d Dialer
		c, resp, err := d.Dial(wsBase+"/ws", nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer c.Close()
		if resp.ProtoMajor != 1 {
			t.Fatalf("ProtoMajor = %d, want 1", resp.ProtoMajor)
		}
	})

	t.Run("h2c_only", func(t *testing.T) {
		skipIfNoH2Client(t)
		d := Dialer{Protocols: newProtocols(false, false, true)}
		c, resp, err := d.Dial(wsBase+"/ws", nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer c.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("ProtoMajor = %d, want 2", resp.ProtoMajor)
		}
		if err := c.WriteMessage(TextMessage, []byte("hello-h2c")); err != nil {
			t.Fatal(err)
		}
		if _, got, err := c.ReadMessage(); err != nil || string(got) != "hello-h2c" {
			t.Fatalf("ReadMessage = (%q, %v)", got, err)
		}
	})

	t.Run("h2c_with_http1_fallback_on_405", func(t *testing.T) {
		skipIfNoH2Client(t)
		d := Dialer{Protocols: newProtocols(true, false, true)}
		c, resp, err := d.Dial(wsBase+"/get-only", nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer c.Close()
		if resp.ProtoMajor != 1 {
			t.Fatalf("ProtoMajor = %d, want 1", resp.ProtoMajor)
		}
	})

	t.Run("h2c_with_http1_fallback_against_plain_http1_server", func(t *testing.T) {
		skipIfNoH2Client(t)
		h1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = upgrader.Serve(w, r, nil, func(c *Conn) {
				mt, p, err := c.ReadMessage()
				if err == nil {
					_ = c.WriteMessage(mt, p)
				}
			})
		}))
		defer h1Srv.Close()

		d := Dialer{Protocols: newProtocols(true, false, true)}
		c, resp, err := d.Dial("ws"+strings.TrimPrefix(h1Srv.URL, "http"), nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer c.Close()
		if resp.ProtoMajor != 1 {
			t.Fatalf("ProtoMajor = %d, want 1", resp.ProtoMajor)
		}
		if err := c.WriteMessage(TextMessage, []byte("plain-h1")); err != nil {
			t.Fatal(err)
		}
		if _, got, err := c.ReadMessage(); err != nil || string(got) != "plain-h1" {
			t.Fatalf("ReadMessage = (%q, %v)", got, err)
		}
	})
}

func TestClientH2DeadlinesAndClose(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	t.Run("read_deadline_timeout_and_extension", func(t *testing.T) {
		upgrader := Upgrader{}
		srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = upgrader.Serve(w, r, nil, func(c *Conn) {
				// Send one message after 40ms, then go silent so the next read times out.
				time.Sleep(40 * time.Millisecond)
				_ = c.WriteMessage(TextMessage, []byte("ping"))
				_, _, _ = c.ReadMessage()
			})
		}))

		d := Dialer{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Protocols:       newProtocols(false, true, false),
		}
		c, resp, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer c.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("ProtoMajor = %d, want 2", resp.ProtoMajor)
		}

		// Set a deadline that succeeds, then extend it before expiry.
		if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		_, got, err := c.ReadMessage()
		if err != nil || string(got) != "ping" {
			t.Fatalf("ReadMessage = (%q, %v), want ping", got, err)
		}

		// Now set a short deadline that expires while blocked in ReadMessage.
		if err := c.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		_, _, err = c.ReadMessage()
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ReadMessage err = %v, want os.ErrDeadlineExceeded", err)
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected net.Error Timeout()=true, got %v", err)
		}
	})

	t.Run("write_deadline_timeout_under_backpressure", func(t *testing.T) {
		unblockServer := make(chan struct{})
		defer close(unblockServer)

		upgrader := Upgrader{}
		srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = upgrader.Serve(w, r, nil, func(c *Conn) {
				// Never read so HTTP/2 flow control window fills up.
				<-unblockServer
			})
		}))

		d := Dialer{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Protocols:       newProtocols(false, true, false),
		}
		c, resp, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer c.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("ProtoMajor = %d, want 2", resp.ProtoMajor)
		}

		if err := c.SetWriteDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		// Write more than the server's stream receive window (1 MiB in net/http h2).
		big := make([]byte, 4<<20)
		err = c.WriteMessage(BinaryMessage, big)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("WriteMessage err = %v, want os.ErrDeadlineExceeded", err)
		}
	})

	t.Run("concurrent_close_unblocks_read_and_write", func(t *testing.T) {
		unblockServer := make(chan struct{})
		defer close(unblockServer)

		upgrader := Upgrader{}
		srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = upgrader.Serve(w, r, nil, func(c *Conn) {
				<-unblockServer
			})
		}))

		d := Dialer{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Protocols:       newProtocols(false, true, false),
		}
		c, _, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, _ = c.ReadMessage()
		}()
		go func() {
			defer wg.Done()
			_ = c.WriteMessage(BinaryMessage, make([]byte, 4<<20))
		}()

		time.Sleep(50 * time.Millisecond)
		_ = c.Close()

		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not unblock concurrent Read/Write")
		}
	})
}

func TestClientH2SecurityAndEdgeCases(t *testing.T) {
	t.Run("reject_pseudo_header_injection", func(t *testing.T) {
		var d Dialer
		c, _, err := d.Dial("wss://example.com/ws", http.Header{":protocol": {"evil"}})
		if err == nil {
			c.Close()
			t.Fatal("expected error for pseudo-header in requestHeader")
		}
	})

	t.Run("empty_protocols_rejected", func(t *testing.T) {
		d := Dialer{Protocols: &http.Protocols{}}
		c, _, err := d.Dial("wss://example.com/ws", nil)
		if err == nil {
			c.Close()
			t.Fatal("expected error for empty Protocols")
		}
	})

	t.Run("custom_NetDialTLSContext_does_not_loop_on_fallback", func(t *testing.T) {
		skipIfNoH2Client(t)
		for _, part := range strings.Split(os.Getenv("GODEBUG"), ",") {
			if strings.TrimSpace(part) == "http2xconnect=1" {
				t.Skip("GODEBUG=http2xconnect=1 is already set in environment")
			}
		}

		srv := newH2EchoServer(t, Upgrader{}, nil)
		var dialCount atomic.Int32
		d := Dialer{
			NetDialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialCount.Add(1)
				return tls.Dial(network, addr, &tls.Config{
					InsecureSkipVerify: true,
					NextProtos:         []string{"h2"},
				})
			},
			HandshakeTimeout: 3 * time.Second,
			Protocols:        newProtocols(true, true, false),
		}
		c, _, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
		if err == nil {
			c.Close()
			t.Fatal("expected error when custom NetDialTLSContext negotiates h2 without Extended CONNECT")
		}
		if dialCount.Load() != 1 {
			t.Fatalf("dialCount = %d, want 1 (must not loop)", dialCount.Load())
		}
	})

	t.Run("http2_only_fails_against_http1_only_tls_server", func(t *testing.T) {
		upgrader := Upgrader{}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = upgrader.Serve(w, r, nil, func(c *Conn) {})
		}))
		defer srv.Close()

		d := Dialer{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Protocols:       newProtocols(false, true, false),
		}
		c, _, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
		if err == nil {
			c.Close()
			t.Fatal("expected error when HTTP/2-only dialer connects to HTTP/1.1-only server")
		}
	})
}

func TestClientH2HandshakeTimeoutAndUnsolicitedCompression(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	t.Run("stalled_error_body_respects_handshake_timeout", func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)

		srv := newH2EchoServer(t, Upgrader{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "partial")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-unblock
		}))

		d := Dialer{
			TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
			HandshakeTimeout: 200 * time.Millisecond,
			Protocols:        newProtocols(false, true, false),
		}
		start := time.Now()
		c, resp, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
		elapsed := time.Since(start)
		if !errors.Is(err, ErrBadHandshake) {
			if c != nil {
				c.Close()
			}
			t.Fatalf("Dial err = %v, want ErrBadHandshake", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("stalled error body took %v, expected HandshakeTimeout to bound it", elapsed)
		}
		if resp == nil || resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("resp = %+v, want 502", resp)
		}
	})

	t.Run("reject_unsolicited_compression", func(t *testing.T) {
		srv := newH2EchoServer(t, Upgrader{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Sec-WebSocket-Extensions", "permessage-deflate; server_no_context_takeover; client_no_context_takeover")
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		}))

		d := Dialer{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			EnableCompression: false,
			Protocols:         newProtocols(false, true, false),
		}
		c, _, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
		if !errors.Is(err, errInvalidCompression) {
			if c != nil {
				c.Close()
			}
			t.Fatalf("Dial err = %v, want %v", err, errInvalidCompression)
		}
	})
}

func TestClientH2ViaHTTPAndHTTPSProxy(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	upgrader := Upgrader{}
	backend := newH2EchoServer(t, upgrader, nil)

	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		dst, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		src, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			dst.Close()
			return
		}
		defer src.Close()
		defer dst.Close()
		_, _ = io.WriteString(src, "HTTP/1.1 200 Connection Established\r\n\r\n")

		// Drain any buffered bytes from brw before raw copy.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(dst, bufio.NewReader(io.MultiReader(brw.Reader, src)))
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(src, dst)
		}()
		wg.Wait()
	})

	for _, httpsProxy := range []bool{false, true} {
		name := "http_proxy"
		if httpsProxy {
			name = "https_proxy"
		}
		t.Run(name, func(t *testing.T) {
			var proxySrv *httptest.Server
			if httpsProxy {
				proxySrv = httptest.NewUnstartedServer(proxyHandler)
				// Enable HTTP/2 on proxy server too, to verify client keeps proxy hop on HTTP/1.1!
				proxySrv.EnableHTTP2 = true
				proxySrv.StartTLS()
			} else {
				proxySrv = httptest.NewServer(proxyHandler)
			}
			defer proxySrv.Close()

			proxyURL, _ := url.Parse(proxySrv.URL)
			d := Dialer{
				Proxy:            http.ProxyURL(proxyURL),
				TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
				HandshakeTimeout: 5 * time.Second,
				Protocols:        newProtocols(false, true, false),
			}
			c, resp, err := d.Dial("wss"+strings.TrimPrefix(backend.URL, "https"), nil)
			if err != nil {
				t.Fatalf("Dial via %s: %v", name, err)
			}
			defer c.Close()

			if resp.ProtoMajor != 2 {
				t.Fatalf("resp.ProtoMajor = %d, want 2", resp.ProtoMajor)
			}
			if err := c.WriteMessage(TextMessage, []byte("via-"+name)); err != nil {
				t.Fatal(err)
			}
			if _, got, err := c.ReadMessage(); err != nil || string(got) != "via-"+name {
				t.Fatalf("ReadMessage = (%q, %v)", got, err)
			}
		})
	}
}

// TestClientH2Unavailable verifies that when this build's HTTP/2 client cannot
// send Extended CONNECT (Go 1.27 without -tags http2legacy), dials that opt in
// to HTTP/2 fail with ErrHTTP2ExtendedConnectUnavailable instead of silently
// falling back to HTTP/1.1.
func TestClientH2Unavailable(t *testing.T) {
	ok, err := h2ClientSupported()
	if err != nil {
		t.Fatalf("probing HTTP/2 client support: %v", err)
	}
	if ok {
		t.Skip("HTTP/2 Extended CONNECT client is available in this build")
	}

	var calls atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// net/http passes the h2c "PRI *" preface to HTTP/1.1 handlers (for
		// x/net/http2/h2c); only count real handshake attempts.
		if r.Method != "PRI" {
			calls.Add(1)
		}
		var u Upgrader
		_ = u.Serve(w, r, nil, func(c *Conn) {})
	})
	tlsSrv := newH2EchoServer(t, Upgrader{}, h)
	h1Srv := httptest.NewServer(h)
	t.Cleanup(h1Srv.Close)

	for _, tc := range []struct {
		name      string
		url       string
		protocols *http.Protocols
	}{
		{"h2_only", "wss" + strings.TrimPrefix(tlsSrv.URL, "https"), newProtocols(false, true, false)},
		{"h2_and_http1", "wss" + strings.TrimPrefix(tlsSrv.URL, "https"), newProtocols(true, true, false)},
		{"h2c_and_http1_against_http1_server", "ws" + strings.TrimPrefix(h1Srv.URL, "http"), newProtocols(true, false, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls.Store(0)
			d := Dialer{
				TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
				Protocols:        tc.protocols,
				HandshakeTimeout: 5 * time.Second,
			}
			c, _, err := d.Dial(tc.url, nil)
			if c != nil {
				c.Close()
			}
			if !errors.Is(err, ErrHTTP2ExtendedConnectUnavailable) {
				t.Fatalf("Dial err = %v, want %v", err, ErrHTTP2ExtendedConnectUnavailable)
			}
			if calls.Load() != 0 {
				t.Fatalf("server handler calls = %d, want 0 (must not fall back)", calls.Load())
			}
		})
	}
}

func TestClientH2HandshakeCancellation(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	t.Run("while_waiting_for_settings", func(t *testing.T) {
		// A TLS server that negotiates h2 but never sends SETTINGS.
		certSrv := httptest.NewTLSServer(http.NotFoundHandler())
		certs := certSrv.TLS.Certificates
		certSrv.Close()
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: certs,
			NextProtos:   []string{"h2"},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_, _ = io.Copy(io.Discard, c)
				}()
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		d := Dialer{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Protocols:       newProtocols(true, true, false),
		}
		start := time.Now()
		c, _, err := d.DialContext(ctx, "wss://"+ln.Addr().String()+"/ws", nil)
		if c != nil {
			c.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialContext err = %v, want %v", err, context.DeadlineExceeded)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("DialContext took %v after cancellation", elapsed)
		}
	})

	t.Run("while_waiting_for_response_headers", func(t *testing.T) {
		srv := newH2EchoServer(t, Upgrader{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		d := Dialer{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Protocols:       newProtocols(true, true, false),
		}
		start := time.Now()
		c, _, err := d.DialContext(ctx, "wss"+strings.TrimPrefix(srv.URL, "https"), nil)
		if c != nil {
			c.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialContext err = %v, want %v", err, context.DeadlineExceeded)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("DialContext took %v after cancellation", elapsed)
		}
	})

	// Cancel the dial context from the GotFirstResponseByte trace hook, which
	// http2 calls as response headers arrive, so that cancellation races with
	// the response handling paths in handshakeH2. Run with -race.
	for _, status := range []int{http.StatusOK, http.StatusMethodNotAllowed, http.StatusForbidden} {
		t.Run(fmt.Sprintf("at_response_headers_%d", status), func(t *testing.T) {
			upgrader := Upgrader{}
			srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					// HTTP/1.1 fallback after 405.
					_ = upgrader.Serve(w, r, nil, func(c *Conn) {})
					return
				}
				if status == http.StatusOK {
					_ = upgrader.Serve(w, r, nil, func(c *Conn) {
						_, _, _ = c.ReadMessage()
					})
					return
				}
				w.WriteHeader(status)
			}))
			wsURL := "wss" + strings.TrimPrefix(srv.URL, "https")
			for i := 0; i < 20; i++ {
				ctx, cancel := context.WithCancel(context.Background())
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
					GotFirstResponseByte: cancel,
				})
				d := Dialer{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
					Protocols:       newProtocols(true, true, false),
				}
				c, _, err := d.DialContext(ctx, wsURL, nil)
				cancel()
				if c != nil {
					c.Close()
				}
				if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, ErrBadHandshake) {
					t.Fatalf("iteration %d: DialContext err = %v", i, err)
				}
			}
		})
	}
}

func TestClientH2PastDeadlineInterruptsBlockedIO(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	unblockServer := make(chan struct{})
	defer close(unblockServer)
	upgrader := Upgrader{}
	srv := newH2EchoServer(t, upgrader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never read or write, so client reads block and the HTTP/2 flow
		// control window fills up for client writes.
		_ = upgrader.Serve(w, r, nil, func(c *Conn) {
			<-unblockServer
		})
	}))
	wsURL := "wss" + strings.TrimPrefix(srv.URL, "https")
	dial := func(t *testing.T) *Conn {
		t.Helper()
		d := Dialer{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Protocols:       newProtocols(false, true, false),
		}
		c, _, err := d.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	waitErr := func(t *testing.T, errc <-chan error) {
		t.Helper()
		select {
		case err := <-errc:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("err = %v, want %v", err, os.ErrDeadlineExceeded)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("past deadline did not interrupt blocked I/O")
		}
	}

	t.Run("read", func(t *testing.T) {
		c := dial(t)
		errc := make(chan error, 1)
		go func() {
			_, _, err := c.ReadMessage()
			errc <- err
		}()
		time.Sleep(50 * time.Millisecond)
		if err := c.SetReadDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		waitErr(t, errc)
	})

	t.Run("write", func(t *testing.T) {
		c := dial(t)
		errc := make(chan error, 1)
		go func() {
			errc <- c.WriteMessage(BinaryMessage, make([]byte, 4<<20))
		}()
		time.Sleep(100 * time.Millisecond)
		if err := c.NetConn().SetWriteDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		waitErr(t, errc)
	})
}

func TestClientH2OversizedResponseHeaders(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}

	for _, tc := range []struct {
		name    string
		headers int // 64 KiB each, against a 1 MiB limit.
		want    func(error) bool
	}{
		// Exceeded within the last frame: x/net reports a StreamError,
		// which the dialer maps to errHandshakeResponseTooLarge.
		{"just_over_limit", 16, func(err error) bool { return errors.Is(err, errHandshakeResponseTooLarge) }},
		// Exceeded by more than a frame: x/net stops decoding and reports a
		// generic connection error, which is passed through.
		{"far_over_limit", 40, func(err error) bool {
			var ce http2.ConnectionError
			return errors.As(err, &ce) && http2.ErrCode(ce) == http2.ErrCodeProtocol
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newH2EchoServer(t, Upgrader{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for i := 0; i < tc.headers; i++ {
					w.Header().Set(fmt.Sprintf("X-Big-%d", i), strings.Repeat(fmt.Sprintf("%x", i%16), 64<<10))
				}
				w.WriteHeader(http.StatusOK)
			}))
			d := Dialer{
				TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
				Protocols:        newProtocols(false, true, false),
				HandshakeTimeout: 5 * time.Second,
			}
			c, _, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
			if c != nil {
				c.Close()
			}
			if !tc.want(err) {
				t.Fatalf("Dial err = %T %v", err, err)
			}
		})
	}
}
