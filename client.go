// Copyright 2013 The Gorilla WebSocket Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package websocket

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"time"
)

// ErrBadHandshake is returned when the server response to opening handshake is
// invalid.
var ErrBadHandshake = errors.New("websocket: bad handshake")

var errInvalidCompression = errors.New("websocket: invalid compression negotiation")

var errHandshakeResponseTooLarge = errors.New("websocket: handshake response too large")

// maxHandshakeResponseSize is the maximum size of the HTTP response to a
// handshake or proxy CONNECT request.
const maxHandshakeResponseSize = 1 << 20

// NewClient creates a new client connection using the given net connection.
// The URL u specifies the host and request URI. Use requestHeader to specify
// the origin (Origin), subprotocols (Sec-WebSocket-Protocol) and cookies
// (Cookie). Use the response.Header to get the selected subprotocol
// (Sec-WebSocket-Protocol) and cookies (Set-Cookie).
//
// If the WebSocket handshake fails, ErrBadHandshake is returned along with a
// non-nil *http.Response so that callers can handle redirects, authentication,
// etc.
//
// Deprecated: Use Dialer instead.
func NewClient(netConn net.Conn, u *url.URL, requestHeader http.Header, readBufSize, writeBufSize int) (c *Conn, response *http.Response, err error) {
	d := Dialer{
		ReadBufferSize:  readBufSize,
		WriteBufferSize: writeBufSize,
		NetDial: func(net, addr string) (net.Conn, error) {
			return netConn, nil
		},
	}
	return d.Dial(u.String(), requestHeader)
}

// A Dialer contains options for connecting to WebSocket server.
//
// It is safe to call Dialer's methods concurrently.
type Dialer struct {
	// The following custom dial functions can be set to establish
	// connections to either the backend server or the proxy (if it
	// exists). The scheme of the dialed entity (either backend or
	// proxy) determines which custom dial function is selected:
	// either NetDialTLSContext for HTTPS or NetDialContext/NetDial
	// for HTTP. Since the "Proxy" function can determine the scheme
	// dynamically, it can make sense to set multiple custom dial
	// functions simultaneously.
	//
	// NetDial specifies the dial function for creating TCP connections. If
	// NetDial is nil, net.Dialer DialContext is used.
	// If "Proxy" field is also set, this function dials the proxy--not
	// the backend server.
	NetDial func(network, addr string) (net.Conn, error)

	// NetDialContext specifies the dial function for creating TCP connections. If
	// NetDialContext is nil, NetDial is used.
	// If "Proxy" field is also set, this function dials the proxy--not
	// the backend server.
	NetDialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// NetDialTLSContext specifies the dial function for creating TLS/TCP connections. If
	// NetDialTLSContext is nil, NetDialContext is used.
	// If NetDialTLSContext is set, Dial assumes the TLS handshake is done there and
	// TLSClientConfig is ignored.
	// If "Proxy" field is also set, this function dials the proxy (and performs
	// the TLS handshake with the proxy, ignoring TLSClientConfig). In this TLS proxy
	// dialing case the TLSClientConfig could still be necessary for TLS to the backend server.
	NetDialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// Proxy specifies a function to return a proxy for a given
	// Request. If the function returns a non-nil error, the
	// request is aborted with the provided error.
	// If Proxy is nil or returns a nil *URL, no proxy is used.
	Proxy func(*http.Request) (*url.URL, error)

	// TLSClientConfig specifies the TLS configuration to use with tls.Client.
	// If nil, the default configuration is used.
	// If NetDialTLSContext is set, Dial assumes the TLS handshake
	// is done there and TLSClientConfig is ignored.
	TLSClientConfig *tls.Config

	// HandshakeTimeout specifies the duration for the handshake to complete.
	HandshakeTimeout time.Duration

	// ReadBufferSize and WriteBufferSize specify I/O buffer sizes in bytes. If a buffer
	// size is zero, then a useful default size is used. The I/O buffer sizes
	// do not limit the size of the messages that can be sent or received.
	ReadBufferSize, WriteBufferSize int

	// WriteBufferPool is a pool of buffers for write operations. If the value
	// is not set, then write buffers are allocated to the connection for the
	// lifetime of the connection.
	//
	// A pool is most useful when the application has a modest volume of writes
	// across a large number of connections.
	//
	// Applications should use a single pool for each unique value of
	// WriteBufferSize.
	WriteBufferPool BufferPool

	// Subprotocols specifies the client's requested subprotocols.
	Subprotocols []string

	// EnableCompression specifies if the client should attempt to negotiate
	// per message compression (RFC 7692). Setting this value to true does not
	// guarantee that compression will be supported. Currently only "no context
	// takeover" modes are supported.
	//
	// A small compressed message can expand to roughly a thousand times its
	// size. Use Conn.SetReadLimit to bound the size of messages read from
	// the peer.
	EnableCompression bool

	// Jar specifies the cookie jar.
	// If Jar is nil, cookies are not sent in requests and ignored
	// in responses.
	Jar http.CookieJar

	// Protocols specifies the HTTP protocols the dialer may use.
	//
	// If Protocols is nil, the dialer uses HTTP/1.1 Upgrade only.
	//
	// WebSocket over HTTP/2 (RFC 8441 Extended CONNECT) is opt-in. To attempt
	// HTTP/2 for wss:// URLs and fall back to HTTP/1.1 Upgrade when the server
	// does not advertise Extended CONNECT or responds with 405 Method Not
	// Allowed:
	//
	//	var p http.Protocols
	//	p.SetHTTP1(true)
	//	p.SetHTTP2(true)
	//	dialer.Protocols = &p
	//
	// Without SetHTTP1, the dialer requires HTTP/2 and never falls back. Use
	// SetUnencryptedHTTP2 to enable cleartext HTTP/2 (h2c) for ws:// URLs.
	//
	// Over HTTP/2, a read deadline that expires while a read is blocked
	// aborts the stream, so the connection can no longer be written to
	// either (for example, to send a close message).
	//
	// On Go 1.27, HTTP/2 Extended CONNECT requires building with
	// -tags http2legacy (https://go.dev/issue/53208). Without it, dials that
	// attempt HTTP/2 fail with ErrHTTP2ExtendedConnectUnavailable.
	//
	// Protocols doesn't include HTTP/3: see HTTP3Transport. With
	// HTTP3Transport, a non-nil Protocols without any protocol, i.e.
	// &http.Protocols{}, means HTTP/3 only.
	Protocols *http.Protocols

	// HTTP3Transport, if set, is used to open wss:// connections over
	// HTTP/3 with Extended CONNECT (RFC 9220). It must be an HTTP/3
	// http.RoundTripper that sends the :protocol pseudo-header from
	// Request.Proto, like the http3.Transport of
	// github.com/quic-go/quic-go/http3:
	//
	//	dialer.HTTP3Transport = &http3.Transport{}
	//
	// The dialer tries HTTP/3 first, unless a proxy is used. When the HTTP/3
	// request fails, or the server responds with 405 Method Not Allowed, it
	// falls back to the protocols in Protocols, if any. With Protocols set to
	// &http.Protocols{}, it requires HTTP/3 and never falls back. Note that
	// when UDP is blocked, the fallback only happens when the HTTP/3
	// transport gives up, e.g. after its QUIC handshake timeout.
	//
	// HTTP/3 attempts don't use TLSClientConfig, NetDial, NetDialContext,
	// or NetDialTLSContext: configure HTTP3Transport instead. The dialer
	// passes the context of DialContext, with its values, to
	// HTTP3Transport, and HandshakeTimeout covers the HTTP/3 attempt and the
	// fallback.
	//
	// The dialer doesn't close HTTP3Transport: closing the connection only
	// closes its stream, after the data that was written, or resets it when
	// a write is blocked, e.g. by flow control. Over HTTP/3, as
	// over HTTP/2, a read deadline that expires while a read is blocked
	// aborts the stream. The transport doesn't expose its QUIC connections,
	// so RemoteAddr returns the host and port of the URL, and LocalAddr an
	// empty address, both with the "udp" network.
	HTTP3Transport http.RoundTripper
}

// Dial creates a new client connection by calling DialContext with a background context.
func (d *Dialer) Dial(urlStr string, requestHeader http.Header) (*Conn, *http.Response, error) {
	return d.DialContext(context.Background(), urlStr, requestHeader)
}

var errMalformedURL = errors.New("malformed ws or wss URL")

func hostPortNoPort(u *url.URL) (hostPort, hostNoPort string) {
	hostPort = u.Host
	hostNoPort = u.Host
	if i := strings.LastIndex(u.Host, ":"); i > strings.LastIndex(u.Host, "]") {
		hostNoPort = hostNoPort[:i]
	} else {
		switch u.Scheme {
		case "wss":
			hostPort += ":443"
		case "https":
			hostPort += ":443"
		default:
			hostPort += ":80"
		}
	}
	return hostPort, hostNoPort
}

// DefaultDialer is a dialer with all fields set to the default values.
var DefaultDialer = &Dialer{
	Proxy:            http.ProxyFromEnvironment,
	HandshakeTimeout: 45 * time.Second,
}

// nilDialer is dialer to use when receiver is nil.
var nilDialer = *DefaultDialer

var errNoProtocol = errors.New("websocket: no supported HTTP protocol configured")

// dialProtocols returns the protocols that DialContext may use over TCP.
func (d *Dialer) dialProtocols(scheme string) (tryH2, allowHTTP1 bool) {
	if d.Protocols == nil {
		return false, true
	}
	if scheme == "https" {
		tryH2 = d.Protocols.HTTP2()
	} else {
		tryH2 = d.Protocols.UnencryptedHTTP2()
	}
	return tryH2, d.Protocols.HTTP1()
}

func negotiatedProtocol(conn net.Conn) string {
	if cs, ok := conn.(connectionStater); ok {
		return cs.ConnectionState().NegotiatedProtocol
	}
	return ""
}

// DialContext creates a new client connection. Use requestHeader to specify the
// origin (Origin), subprotocols (Sec-WebSocket-Protocol) and cookies (Cookie).
// Use the response.Header to get the selected subprotocol
// (Sec-WebSocket-Protocol) and cookies (Set-Cookie).
//
// The context will be used in the request and in the Dialer.
//
// If the WebSocket handshake fails, ErrBadHandshake is returned along with a
// non-nil *http.Response so that callers can handle redirects, authentication,
// etcetera. The response body may not contain the entire response and does not
// need to be closed by the application.
func (d *Dialer) DialContext(ctx context.Context, urlStr string, requestHeader http.Header) (*Conn, *http.Response, error) {
	if d == nil {
		d = &nilDialer
	}

	u, err := url.Parse(urlStr)
	if err != nil {
		return nil, nil, err
	}

	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	default:
		return nil, nil, errMalformedURL
	}

	if u.User != nil {
		// User name and password are not allowed in websocket URIs.
		return nil, nil, errMalformedURL
	}

	tryH2, allowHTTP1 := d.dialProtocols(u.Scheme)
	// HTTP/3 always uses TLS.
	tryH3 := d.HTTP3Transport != nil && u.Scheme == "https"
	if !tryH3 && !tryH2 && !allowHTTP1 {
		return nil, nil, errNoProtocol
	}

	reqHost, userHeaders, err := d.prepareUserHeaders(u, requestHeader)
	if err != nil {
		return nil, nil, err
	}

	if d.HandshakeTimeout != 0 {
		var cancel func()
		ctx, cancel = context.WithTimeout(ctx, d.HandshakeTimeout)
		defer cancel()
	}

	var proxyURL *url.URL
	if d.Proxy != nil {
		proxyReq := &http.Request{
			Method:     http.MethodGet,
			URL:        u,
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     userHeaders,
			Host:       reqHost,
		}
		proxyURL, err = d.Proxy(proxyReq.WithContext(ctx))
		if err != nil {
			return nil, nil, err
		}
	}

	if tryH3 && proxyURL != nil {
		// HTTP/3 can't go through an HTTP proxy.
		tryH3 = false
		if !tryH2 && !allowHTTP1 {
			return nil, nil, errors.New("websocket: HTTP/3 can't be used with a proxy, and no other protocol is configured")
		}
	}

	if tryH3 {
		canFallback := tryH2 || allowHTTP1
		conn, resp, fallback, err := d.handshakeH3(ctx, u, reqHost, d.buildExtendedConnectHeaders(u, userHeaders), canFallback)
		if !fallback {
			return conn, resp, err
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		// Fall back to HTTP/2 or HTTP/1.1 below.
	}

	if tryH2 {
		netConn, stopAbort, err := d.dialNetConn(ctx, proxyURL, u, true, allowHTTP1, false)
		if err != nil {
			return nil, nil, err
		}
		if u.Scheme == "https" {
			proto := negotiatedProtocol(netConn)
			switch proto {
			case "h2":
				canFallback := allowHTTP1 && !(proxyURL == nil && d.NetDialTLSContext != nil)
				conn, resp, fallback, err := d.handshakeH2(ctx, netConn, stopAbort, u, reqHost, d.buildH2Headers(u, userHeaders), canFallback, false)
				if !fallback {
					return conn, resp, err
				}
				// Fall through to HTTP/1.1 fallback below.
			case "", "http/1.1":
				if !allowHTTP1 {
					_ = stopAbort()
					_ = netConn.Close()
					return nil, nil, errors.New("websocket: server did not negotiate HTTP/2")
				}
				return d.handshakeHTTP1(ctx, netConn, stopAbort, u, reqHost, userHeaders)
			default:
				_ = stopAbort()
				_ = netConn.Close()
				return nil, nil, fmt.Errorf("websocket: protocol %q was negotiated but is not supported", proto)
			}
		} else {
			conn, resp, fallback, err := d.handshakeH2(ctx, netConn, stopAbort, u, reqHost, d.buildH2Headers(u, userHeaders), allowHTTP1, true)
			if !fallback {
				return conn, resp, err
			}
			// Fall through to HTTP/1.1 fallback below.
		}

		// Fallback to HTTP/1.1 Upgrade on a fresh connection.
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		netConn, stopAbort, err = d.dialNetConn(ctx, proxyURL, u, false, true, true)
		if err != nil {
			return nil, nil, err
		}
		return d.handshakeHTTP1(ctx, netConn, stopAbort, u, reqHost, userHeaders)
	}

	netConn, stopAbort, err := d.dialNetConn(ctx, proxyURL, u, false, true, false)
	if err != nil {
		return nil, nil, err
	}
	if u.Scheme == "https" {
		if proto := negotiatedProtocol(netConn); proto != "" && proto != "http/1.1" {
			_ = stopAbort()
			_ = netConn.Close()
			return nil, nil, fmt.Errorf(
				"websocket: protocol %q was negotiated but is not supported for HTTP/1.1",
				proto,
			)
		}
	}
	return d.handshakeHTTP1(ctx, netConn, stopAbort, u, reqHost, userHeaders)
}

// prepareUserHeaders validates requestHeader and returns the effective Host
// and filtered user headers (without WebSocket handshake headers or framing
// headers).
func (d *Dialer) prepareUserHeaders(u *url.URL, requestHeader http.Header) (string, http.Header, error) {
	reqHost := u.Host
	hdr := make(http.Header, len(requestHeader))
	for k, vs := range requestHeader {
		if strings.HasPrefix(k, ":") {
			return "", nil, errors.New("websocket: invalid header name: " + k)
		}
		ck := http.CanonicalHeaderKey(k)
		switch {
		case ck == "Host":
			if len(vs) > 0 {
				reqHost = vs[0]
			}
		case ck == "Upgrade" ||
			ck == "Connection" ||
			ck == "Sec-Websocket-Key" ||
			ck == "Sec-Websocket-Version" ||
			ck == "Sec-Websocket-Extensions" ||
			(ck == "Sec-Websocket-Protocol" && len(d.Subprotocols) > 0):
			return "", nil, errors.New("websocket: duplicate header not allowed: " + k)
		case ck == "Sec-Websocket-Protocol":
			hdr["Sec-WebSocket-Protocol"] = vs
		case ck == "Content-Length" || ck == "Transfer-Encoding" || ck == "Trailer":
			// Request.Write omits these headers only when their names are
			// canonical. Drop them regardless of case so that they can't
			// alter the request framing.
		default:
			hdr[k] = vs
		}
	}
	return reqHost, hdr, nil
}

// buildH2Headers returns the headers of an HTTP/2 Extended CONNECT request.
// golang.org/x/net/http2 takes the :protocol pseudo-header from the header.
func (d *Dialer) buildH2Headers(u *url.URL, userHeaders http.Header) http.Header {
	hdr := d.buildExtendedConnectHeaders(u, userHeaders)
	hdr[":protocol"] = []string{"websocket"}
	return hdr
}

// buildExtendedConnectHeaders returns the headers of an HTTP/2 or HTTP/3
// Extended CONNECT request, without the :protocol pseudo-header.
func (d *Dialer) buildExtendedConnectHeaders(u *url.URL, userHeaders http.Header) http.Header {
	hdr := make(http.Header, len(userHeaders)+4)
	if d.Jar != nil {
		tmp := &http.Request{Header: hdr}
		for _, cookie := range d.Jar.Cookies(u) {
			tmp.AddCookie(cookie)
		}
	}
	for k, vs := range userHeaders {
		ck := http.CanonicalHeaderKey(k)
		if ck == "Keep-Alive" || ck == "Proxy-Connection" {
			continue
		}
		if ck == "Cookie" {
			hdr["Cookie"] = append(hdr["Cookie"], vs...)
			continue
		}
		hdr[k] = append([]string(nil), vs...)
	}
	hdr["Sec-WebSocket-Version"] = []string{"13"}
	if len(d.Subprotocols) > 0 {
		hdr["Sec-WebSocket-Protocol"] = []string{strings.Join(d.Subprotocols, ", ")}
	}
	if d.EnableCompression {
		hdr["Sec-WebSocket-Extensions"] = []string{"permessage-deflate; server_no_context_takeover; client_no_context_takeover"}
	}
	return hdr
}

func (d *Dialer) dialNetConn(
	ctx context.Context,
	proxyURL *url.URL,
	u *url.URL,
	tryH2, allowHTTP1, forceHTTP1 bool,
) (net.Conn, func() error, error) {
	netDial, err := d.netDialFn(ctx, proxyURL, u, tryH2, allowHTTP1, forceHTTP1)
	if err != nil {
		return nil, nil, err
	}

	hostPort, hostNoPort := hostPortNoPort(u)
	trace := httptrace.ContextClientTrace(ctx)
	if trace != nil && trace.GetConn != nil {
		trace.GetConn(hostPort)
	}

	netConn, err := netDial(ctx, "tcp", hostPort)
	if err != nil {
		return nil, nil, err
	}
	if trace != nil && trace.GotConn != nil {
		trace.GotConn(httptrace.GotConnInfo{
			Conn: netConn,
		})
	}

	stopAbort := abortOnCancel(ctx, netConn)

	// Do TLS handshake over established connection if a proxy exists.
	if proxyURL != nil && u.Scheme == "https" {
		cfg := backendTLSConfig(d.TLSClientConfig, hostNoPort, tryH2, allowHTTP1, forceHTTP1)
		tlsConn := tls.Client(netConn, cfg)
		netConn = tlsConn

		if trace != nil && trace.TLSHandshakeStart != nil {
			trace.TLSHandshakeStart()
		}
		err := doHandshake(ctx, tlsConn, cfg)
		if trace != nil && trace.TLSHandshakeDone != nil {
			trace.TLSHandshakeDone(tlsConn.ConnectionState(), err)
		}

		if err != nil {
			_ = stopAbort()
			_ = netConn.Close()
			return nil, nil, err
		}
	}

	return netConn, stopAbort, nil
}

func (d *Dialer) handshakeHTTP1(
	ctx context.Context,
	netConn net.Conn,
	stopAbort func() error,
	u *url.URL,
	reqHost string,
	userHeaders http.Header,
) (*Conn, *http.Response, error) {
	// Close the network connection when returning an error. The variable
	// netConn is set to nil before the success return at the end of the
	// function.
	defer func() {
		if netConn != nil {
			// It's safe to ignore the error from Close() because this code is
			// only executed when returning a more important error to the
			// application.
			_ = netConn.Close()
		}
	}()
	defer stopAbort()

	challengeKey, err := generateChallengeKey()
	if err != nil {
		return nil, nil, err
	}

	req := &http.Request{
		Method:     http.MethodGet,
		URL:        u,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header, len(userHeaders)+6),
		Host:       reqHost,
	}
	req = req.WithContext(ctx)

	// Set the cookies present in the cookie jar of the dialer.
	if d.Jar != nil {
		for _, cookie := range d.Jar.Cookies(u) {
			req.AddCookie(cookie)
		}
	}

	// Set the request headers using the capitalization for names and values in
	// RFC examples. Although the capitalization shouldn't matter, there are
	// servers that depend on it. The Header.Set method is not used because the
	// method canonicalizes the header names.
	req.Header["Upgrade"] = []string{"websocket"}
	req.Header["Connection"] = []string{"Upgrade"}
	req.Header["Sec-WebSocket-Key"] = []string{challengeKey}
	req.Header["Sec-WebSocket-Version"] = []string{"13"}
	if len(d.Subprotocols) > 0 {
		req.Header["Sec-WebSocket-Protocol"] = []string{strings.Join(d.Subprotocols, ", ")}
	}
	for k, vs := range userHeaders {
		req.Header[k] = vs
	}
	if d.EnableCompression {
		req.Header["Sec-WebSocket-Extensions"] = []string{"permessage-deflate; server_no_context_takeover; client_no_context_takeover"}
	}

	conn := newConn(netConn, false, d.ReadBufferSize, d.WriteBufferSize, d.WriteBufferPool, nil, nil)
	// Bound the size of the handshake response. The limit is lifted once the
	// handshake succeeds.
	limitedConn := &io.LimitedReader{R: netConn, N: maxHandshakeResponseSize}
	conn.br.Reset(limitedConn)

	if err := req.Write(netConn); err != nil {
		return nil, nil, ctxErrOr(ctx, err)
	}

	trace := httptrace.ContextClientTrace(ctx)
	if trace != nil && trace.GotFirstResponseByte != nil {
		if peek, err := conn.br.Peek(1); err == nil && len(peek) == 1 {
			trace.GotFirstResponseByte()
		}
	}

	resp, err := http.ReadResponse(conn.br, req)
	if err != nil && limitedConn.N <= 0 {
		return nil, nil, errHandshakeResponseTooLarge
	}
	if err != nil && ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err != nil {
		if d.TLSClientConfig != nil {
			for _, proto := range d.TLSClientConfig.NextProtos {
				if proto != "http/1.1" && proto != "h2" {
					return nil, nil, fmt.Errorf(
						"websocket: protocol %q was given but is not supported;"+
							"sharing tls.Config with net/http Transport can cause this error: %w",
						proto, err,
					)
				}
			}
		}
		return nil, nil, err
	}

	if d.Jar != nil {
		if rc := resp.Cookies(); len(rc) > 0 {
			d.Jar.SetCookies(u, rc)
		}
	}

	if resp.StatusCode != 101 ||
		!tokenListContainsValue(resp.Header, "Upgrade", "websocket") ||
		!tokenListContainsValue(resp.Header, "Connection", "upgrade") ||
		resp.Header.Get("Sec-Websocket-Accept") != computeAcceptKey(challengeKey) {
		// Before closing the network connection on return from this
		// function, slurp up some of the response to aid application
		// debugging.
		buf := make([]byte, 1024)
		n, _ := io.ReadFull(resp.Body, buf)
		resp.Body = io.NopCloser(bytes.NewReader(buf[:n]))
		return nil, resp, ErrBadHandshake
	}

	if err := d.negotiateClientCompression(resp, conn); err != nil {
		return nil, resp, err
	}

	resp.Body = io.NopCloser(bytes.NewReader([]byte{}))
	limitedConn.N = math.MaxInt64
	conn.subprotocol = resp.Header.Get("Sec-Websocket-Protocol")

	if err := stopAbort(); err != nil {
		return nil, resp, err
	}
	if err := netConn.SetDeadline(time.Time{}); err != nil {
		return nil, resp, err
	}

	// Success! Set netConn to nil to stop the deferred function above from
	// closing the network connection.
	netConn = nil

	return conn, resp, nil
}

func (d *Dialer) negotiateClientCompression(resp *http.Response, conn *Conn) error {
	exts := parseExtensions(resp.Header)
	if !d.EnableCompression && len(exts) > 0 {
		return errInvalidCompression
	}
	for _, ext := range exts {
		if ext[""] != "permessage-deflate" {
			continue
		}
		_, snct := ext["server_no_context_takeover"]
		_, cnct := ext["client_no_context_takeover"]
		if !snct || !cnct {
			return errInvalidCompression
		}
		conn.newCompressionWriter = compressNoContextTakeover
		conn.newDecompressionReader = decompressNoContextTakeover
		break
	}
	return nil
}

// Returns the dial function to establish the connection to either the backend
// server or the proxy (if it exists). If the dialed entity is HTTPS, then the
// returned dial function *also* performs the TLS handshake to the dialed entity.
// NOTE: If a proxy exists, it is possible for a second TLS handshake to be
// necessary over the established connection.
func (d *Dialer) netDialFn(ctx context.Context, proxyURL *url.URL, backendURL *url.URL, tryH2, allowHTTP1, forceHTTP1 bool) (netDialerFunc, error) {
	var netDial netDialerFunc
	if proxyURL != nil {
		// The HTTP/HTTPS proxy hop speaks HTTP/1.1 CONNECT, so never advertise h2 to it.
		netDial = d.netDialFromURL(proxyURL, false, true, false)
	} else {
		netDial = d.netDialFromURL(backendURL, tryH2, allowHTTP1, forceHTTP1)
	}
	// If needed, wrap the dial function to set the connection deadline.
	if deadline, ok := ctx.Deadline(); ok {
		netDial = netDialWithDeadline(netDial, deadline)
	}
	// Proxy dialing is wrapped to implement CONNECT method and possibly proxy auth.
	if proxyURL != nil {
		return proxyFromURL(proxyURL, netDial)
	}
	return netDial, nil
}

// Returns function to create the connection depending on the Dialer's
// custom dialing functions and the passed URL of entity connecting to.
func (d *Dialer) netDialFromURL(u *url.URL, tryH2, allowHTTP1, forceHTTP1 bool) netDialerFunc {
	var netDial netDialerFunc
	switch {
	case d.NetDialContext != nil:
		netDial = d.NetDialContext
	case d.NetDial != nil:
		netDial = func(ctx context.Context, net, addr string) (net.Conn, error) {
			return d.NetDial(net, addr)
		}
	default:
		netDial = (&net.Dialer{}).DialContext
	}
	// If dialed entity is HTTPS, then either use custom TLS dialing function (if exists)
	// or wrap the previously computed "netDial" to use TLS config for handshake.
	if u.Scheme == "https" {
		if d.NetDialTLSContext != nil {
			netDial = d.NetDialTLSContext
		} else {
			netDial = netDialWithTLSHandshake(netDial, d.TLSClientConfig, u, tryH2, allowHTTP1, forceHTTP1)
		}
	}
	return netDial
}

// Returns wrapped "netDial" function, performing TLS handshake after connecting.
func netDialWithTLSHandshake(netDial netDialerFunc, tlsConfig *tls.Config, u *url.URL, tryH2, allowHTTP1, forceHTTP1 bool) netDialerFunc {
	return func(ctx context.Context, unused, addr string) (net.Conn, error) {
		hostPort, hostNoPort := hostPortNoPort(u)
		trace := httptrace.ContextClientTrace(ctx)
		if trace != nil && trace.GetConn != nil {
			trace.GetConn(hostPort)
		}
		// Creates TCP connection to addr using passed "netDial" function.
		conn, err := netDial(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		cfg := backendTLSConfig(tlsConfig, hostNoPort, tryH2, allowHTTP1, forceHTTP1)
		tlsConn := tls.Client(conn, cfg)
		// Do the TLS handshake using TLSConfig over the wrapped connection.
		if trace != nil && trace.TLSHandshakeStart != nil {
			trace.TLSHandshakeStart()
		}
		err = doHandshake(ctx, tlsConn, cfg)
		if trace != nil && trace.TLSHandshakeDone != nil {
			trace.TLSHandshakeDone(tlsConn.ConnectionState(), err)
		}
		if err != nil {
			tlsConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
}

func backendTLSConfig(base *tls.Config, hostNoPort string, tryH2, allowHTTP1, forceHTTP1 bool) *tls.Config {
	cfg := cloneTLSConfig(base)
	if cfg.ServerName == "" {
		cfg.ServerName = hostNoPort
	}
	switch {
	case forceHTTP1:
		cfg.NextProtos = []string{"http/1.1"}
	case !tryH2:
		if len(cfg.NextProtos) > 0 {
			filtered := make([]string, 0, len(cfg.NextProtos))
			hadH2 := false
			for _, p := range cfg.NextProtos {
				if p == "h2" {
					hadH2 = true
					continue
				}
				filtered = append(filtered, p)
			}
			if hadH2 && len(filtered) == 0 {
				filtered = []string{"http/1.1"}
			}
			cfg.NextProtos = filtered
		}
	case len(cfg.NextProtos) == 0:
		if allowHTTP1 {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		} else {
			cfg.NextProtos = []string{"h2"}
		}
	}
	return cfg
}

// Returns wrapped "netDial" function, setting passed deadline.
func netDialWithDeadline(netDial netDialerFunc, deadline time.Time) netDialerFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := netDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		err = c.SetDeadline(deadline)
		if err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}
}

func cloneTLSConfig(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return &tls.Config{}
	}
	return cfg.Clone()
}

func doHandshake(ctx context.Context, tlsConn *tls.Conn, cfg *tls.Config) error {
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	if !cfg.InsecureSkipVerify {
		if err := tlsConn.VerifyHostname(cfg.ServerName); err != nil {
			return err
		}
	}
	return nil
}

// abortOnCancel interrupts I/O on conn when ctx is canceled. Dial functions
// only honor ctx while connecting. The returned function stops the
// interruption. It returns ctx's error if conn may have been interrupted, in
// which case conn must not be used.
func abortOnCancel(ctx context.Context, conn net.Conn) (stop func() error) {
	stopFunc := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Unix(1, 0))
	})
	return func() error {
		if !stopFunc() && ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}
}

// ctxErrOr returns ctx's error if ctx is done, or err otherwise.
func ctxErrOr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
