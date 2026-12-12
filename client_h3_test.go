// Copyright 2026 The Gorilla WebSocket Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package websocket

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// The end-to-end tests of WebSocket over HTTP/3 are in internal/h3test, so
// that this module doesn't depend on quic-go. These tests use a fake
// HTTP3Transport.

// fakeH3Transport records the requests that it receives, and responds with
// respond.
type fakeH3Transport struct {
	respond func(*http.Request) (*http.Response, error)

	mu   sync.Mutex
	reqs []*http.Request
}

func (f *fakeH3Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	return f.respond(req)
}

func (f *fakeH3Transport) requests() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*http.Request(nil), f.reqs...)
}

func h3Response(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		Status:     http.StatusText(status),
		StatusCode: status,
		Proto:      "HTTP/3.0",
		ProtoMajor: 3,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func respondWith(status int, body string) func(*http.Request) (*http.Response, error) {
	return func(req *http.Request) (*http.Response, error) {
		return h3Response(req, status, body), nil
	}
}

var errFakeH3 = errors.New("fake HTTP/3 failure")

func failWith(err error) func(*http.Request) (*http.Response, error) {
	return func(*http.Request) (*http.Response, error) {
		return nil, err
	}
}

func onlyHTTP3() *http.Protocols {
	return &http.Protocols{}
}

func http1Only() *http.Protocols {
	var p http.Protocols
	p.SetHTTP1(true)
	return &p
}

func TestHTTP3Request(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://example.com/")
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "abc"}})

	tr := &fakeH3Transport{respond: respondWith(http.StatusForbidden, "forbidden")}
	d := Dialer{
		HTTP3Transport: tr,
		Protocols:      onlyHTTP3(),
		Subprotocols:   []string{"p1", "p2"},
		Jar:            jar,
	}
	_, resp, err := d.Dial("wss://example.com/a/b?x=y", http.Header{"Origin": {"https://example.com"}})
	if !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("Dial error = %v, want ErrBadHandshake", err)
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Dial response = %v, want 403", resp)
	}
	if body, _ := io.ReadAll(resp.Body); string(body) != "forbidden" {
		t.Errorf("Response body = %q, want %q", body, "forbidden")
	}

	reqs := tr.requests()
	if len(reqs) != 1 {
		t.Fatalf("HTTP3Transport got %d requests, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Method != http.MethodConnect {
		t.Errorf("Method = %q, want CONNECT", req.Method)
	}
	if req.Proto != "websocket" {
		t.Errorf("Proto = %q, want websocket", req.Proto)
	}
	if got, want := req.URL.String(), "https://example.com/a/b?x=y"; got != want {
		t.Errorf("URL = %q, want %q", got, want)
	}
	if req.Host != "example.com" {
		t.Errorf("Host = %q, want example.com", req.Host)
	}
	if req.Body == nil || req.ContentLength != -1 {
		t.Errorf("Body = %v, ContentLength = %d, want a streaming body", req.Body, req.ContentLength)
	}
	for k, want := range map[string]string{
		"Sec-Websocket-Version":  "13",
		"Sec-Websocket-Protocol": "p1, p2",
		"Origin":                 "https://example.com",
		"Cookie":                 "session=abc",
	} {
		if got := headerValue(req.Header, k); got != want {
			t.Errorf("Header %s = %q, want %q", k, got, want)
		}
	}
	// quic-go/http3 rejects requests with pseudo-headers in Header.
	for _, k := range []string{":protocol", "Connection", "Upgrade", "Sec-Websocket-Key"} {
		if v := headerValue(req.Header, k); v != "" {
			t.Errorf("Header has %s: %q", k, v)
		}
	}
}

// headerValue returns the values of the header field k, with a
// case-insensitive match, like HTTP/3 field names.
func headerValue(h http.Header, k string) string {
	var values []string
	for name, vs := range h {
		if strings.EqualFold(name, k) {
			values = append(values, vs...)
		}
	}
	return strings.Join(values, ", ")
}

func TestHTTP3Fallback(t *testing.T) {
	for _, tc := range []struct {
		name    string
		respond func(*http.Request) (*http.Response, error)
	}{
		{"405", respondWith(http.StatusMethodNotAllowed, "")},
		{"error", failWith(errFakeH3)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTLSServer(t)
			defer s.Close()

			tr := &fakeH3Transport{respond: tc.respond}
			d := cstDialer
			d.TLSClientConfig = &tls.Config{RootCAs: rootCAs(t, s.Server)}
			d.HTTP3Transport = tr
			d.Protocols = http1Only()
			ws, resp, err := d.Dial(s.URL, nil)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer ws.Close()
			if resp.ProtoMajor != 1 {
				t.Errorf("Response Proto = %s, want HTTP/1.1", resp.Proto)
			}
			if n := len(tr.requests()); n != 1 {
				t.Errorf("HTTP3Transport got %d requests, want 1", n)
			}
			sendRecv(t, ws)
		})
	}
}

func TestHTTP3NoFallback(t *testing.T) {
	// An unused port: a fallback would fail with a different error.
	const wsURL = "wss://127.0.0.1:1/ws"

	t.Run("HTTP/3 only, 405", func(t *testing.T) {
		d := Dialer{
			HTTP3Transport: &fakeH3Transport{respond: respondWith(http.StatusMethodNotAllowed, "")},
			Protocols:      onlyHTTP3(),
		}
		_, resp, err := d.Dial(wsURL, nil)
		if !errors.Is(err, ErrBadHandshake) || resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("Dial = (%v, %v), want 405 and ErrBadHandshake", resp, err)
		}
	})
	t.Run("HTTP/3 only, error", func(t *testing.T) {
		d := Dialer{
			HTTP3Transport: &fakeH3Transport{respond: failWith(errFakeH3)},
			Protocols:      onlyHTTP3(),
		}
		if _, _, err := d.Dial(wsURL, nil); !errors.Is(err, errFakeH3) {
			t.Fatalf("Dial error = %v, want %v", err, errFakeH3)
		}
	})
	t.Run("403", func(t *testing.T) {
		// Only 405 Method Not Allowed means that the server doesn't
		// support WebSocket over HTTP/3.
		d := Dialer{
			HTTP3Transport: &fakeH3Transport{respond: respondWith(http.StatusForbidden, "")},
			Protocols:      http1Only(),
		}
		_, resp, err := d.Dial(wsURL, nil)
		if !errors.Is(err, ErrBadHandshake) || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Dial = (%v, %v), want 403 and ErrBadHandshake", resp, err)
		}
	})
	t.Run("not HTTP/3", func(t *testing.T) {
		tr := &fakeH3Transport{respond: func(req *http.Request) (*http.Response, error) {
			resp := h3Response(req, http.StatusOK, "")
			resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
			return resp, nil
		}}
		d := Dialer{HTTP3Transport: tr, Protocols: http1Only()}
		_, _, err := d.Dial(wsURL, nil)
		if err == nil || !strings.Contains(err.Error(), "want HTTP/3") {
			t.Fatalf("Dial error = %v, want a protocol error", err)
		}
	})
}

func TestHTTP3NotUsed(t *testing.T) {
	t.Run("ws URL", func(t *testing.T) {
		s := newServer(t)
		defer s.Close()

		tr := &fakeH3Transport{respond: failWith(errFakeH3)}
		d := cstDialer
		d.HTTP3Transport = tr
		ws, _, err := d.Dial(s.URL, nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer ws.Close()
		sendRecv(t, ws)
		if n := len(tr.requests()); n != 0 {
			t.Errorf("HTTP3Transport got %d requests, want 0", n)
		}
	})
	t.Run("ws URL, HTTP/3 only", func(t *testing.T) {
		d := Dialer{
			HTTP3Transport: &fakeH3Transport{respond: failWith(errFakeH3)},
			Protocols:      onlyHTTP3(),
		}
		if _, _, err := d.Dial("ws://127.0.0.1:1/ws", nil); !errors.Is(err, errNoProtocol) {
			t.Fatalf("Dial error = %v, want %v", err, errNoProtocol)
		}
	})
	t.Run("proxy, HTTP/3 only", func(t *testing.T) {
		tr := &fakeH3Transport{respond: failWith(errFakeH3)}
		d := Dialer{
			HTTP3Transport: tr,
			Protocols:      onlyHTTP3(),
			Proxy: func(*http.Request) (*url.URL, error) {
				return url.Parse("http://proxy.example.com:3128")
			},
		}
		_, _, err := d.Dial("wss://example.com/ws", nil)
		if err == nil || !strings.Contains(err.Error(), "proxy") {
			t.Fatalf("Dial error = %v, want a proxy error", err)
		}
		if n := len(tr.requests()); n != 0 {
			t.Errorf("HTTP3Transport got %d requests, want 0", n)
		}
	})
}

func TestHTTP3HandshakeCanceled(t *testing.T) {
	// The transport blocks until the request is canceled. The handshake
	// must stop when ctx is done, without falling back.
	tr := &fakeH3Transport{respond: func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	}}
	d := Dialer{HTTP3Transport: tr, Protocols: http1Only()}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := d.DialContext(ctx, "wss://127.0.0.1:1/ws", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DialContext error = %v, want %v", err, context.DeadlineExceeded)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("DialContext took %s", d)
	}
}

func TestHTTP3FallbackToHTTP2(t *testing.T) {
	skipIfNoH2Client(t)
	if reexecWithH2XConnect(t) {
		return
	}
	srv := newH2EchoServer(t, Upgrader{}, nil)
	tr := &fakeH3Transport{respond: respondWith(http.StatusMethodNotAllowed, "")}
	d := Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		HTTP3Transport:  tr,
		Protocols:       newProtocols(false, true, false),
	}
	ws, resp, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https"), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer ws.Close()
	if resp.ProtoMajor != 2 {
		t.Errorf("Response Proto = %s, want HTTP/2", resp.Proto)
	}
	if n := len(tr.requests()); n != 1 {
		t.Errorf("HTTP3Transport got %d requests, want 1", n)
	}
	sendRecv(t, ws)
}

func TestHTTP3NotUsedWithProxy(t *testing.T) {
	// With a proxy, the dialer skips HTTP/3 and uses HTTP/1.1 through the
	// proxy.
	websocketServer, websocketURL, err := newWebsocketServer(true)
	if err != nil {
		t.Fatalf("error starting websocket server: %v", err)
	}
	defer websocketServer.Close()
	proxyServer, proxyServerURL, err := newProxyServer(false)
	if err != nil {
		t.Fatalf("error starting proxy server: %v", err)
	}
	defer proxyServer.Close()

	tr := &fakeH3Transport{respond: failWith(errFakeH3)}
	d := Dialer{
		Proxy:           http.ProxyURL(proxyServerURL),
		TLSClientConfig: tlsConfig(true, false),
		Subprotocols:    []string{subprotocolV1},
		HTTP3Transport:  tr,
	}
	ws, _, err := d.Dial(websocketURL.String(), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer ws.Close()
	sendReceiveData(t, ws)
	if n := len(tr.requests()); n != 0 {
		t.Errorf("HTTP3Transport got %d requests, want 0", n)
	}
	if n := proxyServer.numCalls(); n != 1 {
		t.Errorf("Proxy got %d calls, want 1", n)
	}
}

func TestHTTP3ContextValues(t *testing.T) {
	// The transport gets the values of the DialContext context, e.g. for
	// tracing.
	type ctxKey struct{}
	tr := &fakeH3Transport{respond: respondWith(http.StatusForbidden, "")}
	d := Dialer{HTTP3Transport: tr, Protocols: onlyHTTP3()}
	ctx := context.WithValue(context.Background(), ctxKey{}, "value")
	if _, _, err := d.DialContext(ctx, "wss://example.com/ws", nil); !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("DialContext error = %v, want ErrBadHandshake", err)
	}
	reqs := tr.requests()
	if len(reqs) != 1 {
		t.Fatalf("HTTP3Transport got %d requests, want 1", len(reqs))
	}
	if got := reqs[0].Context().Value(ctxKey{}); got != "value" {
		t.Errorf("Request context value = %v, want %q", got, "value")
	}
}

func TestHTTP3UnsolicitedCompression(t *testing.T) {
	tr := &fakeH3Transport{respond: func(req *http.Request) (*http.Response, error) {
		resp := h3Response(req, http.StatusOK, "")
		resp.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate; server_no_context_takeover; client_no_context_takeover")
		return resp, nil
	}}
	d := Dialer{HTTP3Transport: tr, Protocols: onlyHTTP3()}
	ws, _, err := d.Dial("wss://example.com/ws", nil)
	if !errors.Is(err, errInvalidCompression) {
		if ws != nil {
			ws.Close()
		}
		t.Fatalf("Dial error = %v, want %v", err, errInvalidCompression)
	}
}
