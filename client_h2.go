// Copyright 2026 The Gorilla WebSocket Authors. All rights reserved.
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
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// errExtendedConnectNotSupportedMsg matches the unexported
// errExtendedConnectNotSupported error returned by golang.org/x/net/http2 and
// net/http/internal/http2 when the peer's initial SETTINGS frame does not
// advertise SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 (RFC 8441).
const errExtendedConnectNotSupportedMsg = "net/http: extended connect not supported by peer"

// errInvalidProtocolHeaderMsg is the error net/http returns from an HTTP/2
// RoundTrip with a ":protocol" header when it does not support Extended
// CONNECT. golang.org/x/net/http2 wraps net/http on Go 1.27 unless built with
// -tags http2legacy (https://go.dev/issue/53208).
const errInvalidProtocolHeaderMsg = `http: invalid header field name ":protocol"`

// ErrHTTP2ExtendedConnectUnavailable is returned by Dialer when it attempts
// WebSocket over HTTP/2 but the HTTP/2 client in this build cannot send
// Extended CONNECT requests. On Go 1.27, build with -tags http2legacy.
var ErrHTTP2ExtendedConnectUnavailable = errors.New("websocket: HTTP/2 Extended CONNECT is not supported by this build; on Go 1.27, build with -tags http2legacy (https://go.dev/issue/53208)")

type connectionStater interface {
	ConnectionState() tls.ConnectionState
}

func isExtendedConnectNotSupported(err error) bool {
	return err != nil && err.Error() == errExtendedConnectNotSupportedMsg
}

// errResponseHeaderListSizeMsg matches the unexported errResponseHeaderListSize
// error that golang.org/x/net/http2 reports, as the Cause of a StreamError,
// when response headers exceed Transport.MaxHeaderListSize by less than a
// frame. Larger excesses are reported as a generic
// ConnectionError(ErrCodeProtocol), which can't be told apart from other
// protocol errors.
const errResponseHeaderListSizeMsg = "http2: response header list larger than advertised limit"

func isResponseHeaderListTooLarge(err error) bool {
	var se http2.StreamError
	return errors.As(err, &se) && se.Cause != nil && se.Cause.Error() == errResponseHeaderListSizeMsg
}

// handshakeH2 performs an RFC 8441 Extended CONNECT WebSocket handshake over an
// already-dialed HTTP/2 (TLS ALPN "h2" or cleartext h2c) network connection.
//
// If fallback is true, netConn has been closed and the caller should fall back
// to an HTTP/1.1 Upgrade on a fresh connection.
func (d *Dialer) handshakeH2(
	ctx context.Context,
	netConn net.Conn,
	stopAbort func() error,
	u *url.URL,
	reqHost string,
	hdr http.Header,
	canFallback bool,
	isH2C bool,
) (conn *Conn, resp *http.Response, fallback bool, err error) {
	t2 := &http2.Transport{
		DisableCompression: true,
		MaxHeaderListSize:  maxHandshakeResponseSize,
		AllowHTTP:          true,
	}

	cc, err := t2.NewClientConn(netConn)
	if err != nil {
		_ = stopAbort()
		_ = netConn.Close()
		return nil, nil, false, ctxErrOr(ctx, err)
	}
	// cc now owns netConn. Close cc on any error or fallback path.
	defer func() {
		if cc != nil {
			_ = cc.Close()
		}
	}()

	if err := stopAbort(); err != nil {
		return nil, nil, false, err
	}
	// Clear the handshake deadline on netConn so it does not kill cc's readLoop.
	// Handshake cancellation from here on is driven by streamCtx.
	if err := netConn.SetDeadline(time.Time{}); err != nil {
		return nil, nil, false, err
	}

	bp := newBuffersPipe()
	streamCtx, streamCancel := context.WithCancel(context.Background())
	if trace := httptrace.ContextClientTrace(ctx); trace != nil {
		streamCtx = httptrace.WithClientTrace(streamCtx, trace)
	}
	defer func() {
		if streamCancel != nil {
			streamCancel()
		}
	}()

	// The callback may run concurrently with the code below, which sets
	// streamCancel to nil to track ownership, so give it its own copy.
	cancelStream := streamCancel
	stopStreamAbort := context.AfterFunc(ctx, func() {
		_ = bp.Close()
		cancelStream()
	})
	defer stopStreamAbort()

	req := &http.Request{
		Method:        http.MethodConnect,
		URL:           u,
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
		Header:        hdr,
		Body:          bp,
		ContentLength: -1,
		Host:          reqHost,
	}
	req = req.WithContext(streamCtx)

	resp, err = cc.RoundTrip(req)
	if err != nil {
		_ = bp.Close()
		if ctx.Err() != nil {
			return nil, nil, false, ctx.Err()
		}
		// Checked before the fallback cases: this is a local limitation, and
		// the caller explicitly asked for HTTP/2.
		if err.Error() == errInvalidProtocolHeaderMsg {
			return nil, nil, false, fmt.Errorf("%w: %w", ErrHTTP2ExtendedConnectUnavailable, err)
		}
		if canFallback {
			if isExtendedConnectNotSupported(err) {
				return nil, nil, true, nil
			}
			// For cleartext h2c, a plain HTTP/1.1 server rejects the HTTP/2
			// preface without sending a SETTINGS frame (MaxConcurrentStreams == 0).
			if isH2C && cc.State().MaxConcurrentStreams == 0 {
				return nil, nil, true, nil
			}
		}
		if isResponseHeaderListTooLarge(err) {
			return nil, nil, false, errHandshakeResponseTooLarge
		}
		return nil, nil, false, err
	}

	if canFallback && resp.StatusCode == http.StatusMethodNotAllowed {
		_ = bp.Close()
		streamCancel()
		streamCancel = nil
		_ = cc.Close()
		cc = nil
		_ = resp.Body.Close()
		return nil, nil, true, nil
	}

	if d.Jar != nil {
		if rc := resp.Cookies(); len(rc) > 0 {
			d.Jar.SetCookies(u, rc)
		}
	}

	// RFC 8441 Section 5: any 2xx status code indicates success.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Close the request body before slurping resp.Body so writeRequestBody
		// exits its Read loop and ctx cancellation can interrupt io.ReadFull.
		_ = bp.Close()
		buf := make([]byte, 1024)
		n, _ := io.ReadFull(resp.Body, buf)
		streamCancel()
		streamCancel = nil
		_ = cc.Close()
		cc = nil
		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(buf[:n]))
		return nil, resp, false, ErrBadHandshake
	}

	if !stopStreamAbort() && ctx.Err() != nil {
		_ = bp.Close()
		streamCancel()
		streamCancel = nil
		_ = cc.Close()
		cc = nil
		_ = resp.Body.Close()
		return nil, resp, false, ctx.Err()
	}

	rawBody := resp.Body
	sc := newClientStreamConn(rawBody, bp, streamCancel, cc, netConn.LocalAddr(), netConn.RemoteAddr())
	conn = newConn(sc, false, d.ReadBufferSize, d.WriteBufferSize, d.WriteBufferPool, nil, nil)
	if err := d.negotiateClientCompression(resp, conn); err != nil {
		_ = sc.Close()
		cc = nil
		streamCancel = nil
		resp.Body = io.NopCloser(bytes.NewReader([]byte{}))
		return nil, resp, false, err
	}

	resp.Body = io.NopCloser(bytes.NewReader([]byte{}))
	conn.subprotocol = resp.Header.Get("Sec-Websocket-Protocol")

	// Ownership of cc and streamCancel has transferred to sc.
	cc = nil
	streamCancel = nil

	return conn, resp, false, nil
}

// buffersPipe connects clientStreamConn writes to an HTTP/2 or HTTP/3 client
// request body reader. It allows writeBuffers to pass multiple slices (e.g.
// WebSocket frame header + payload) to be drained in a single Read so the
// transport emits one DATA frame per WebSocket frame, and waits until the
// next Read confirms that the transport consumed the data. http2 flushes the
// data to the wire before the next Read. quic-go/http3 may still buffer it in
// the QUIC stream.
type buffersPipe struct {
	mu        sync.Mutex
	pending   [][]byte
	flushed   bool
	closed    bool
	readErr   error
	writeErr  error
	readWake  chan struct{}
	writeWake chan struct{}
	// scratch backs pending. It is reused across writeBuffers calls, which
	// clientStreamConn.writeMu serializes; Read touches it only while
	// pending is non-empty, and writeBuffers returns only once pending is
	// drained or cleared.
	scratch [][]byte
}

func newBuffersPipe() *buffersPipe {
	return &buffersPipe{
		flushed:   true,
		readWake:  make(chan struct{}, 1),
		writeWake: make(chan struct{}, 1),
	}
}

func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (bp *buffersPipe) Read(p []byte) (int, error) {
	for {
		bp.mu.Lock()
		if len(bp.pending) == 0 && !bp.flushed {
			// The http2 writeRequestBody loop only re-enters Read after
			// WriteData and Flush completed without error.
			bp.flushed = true
			signalChan(bp.writeWake)
		}
		if len(bp.pending) > 0 {
			n := 0
			for len(bp.pending) > 0 && n < len(p) {
				copied := copy(p[n:], bp.pending[0])
				n += copied
				if copied == len(bp.pending[0]) {
					bp.pending = bp.pending[1:]
				} else {
					bp.pending[0] = bp.pending[0][copied:]
				}
			}
			bp.mu.Unlock()
			return n, nil
		}
		if bp.closed {
			err := bp.readErr
			bp.mu.Unlock()
			if err == nil {
				return 0, io.EOF
			}
			return 0, err
		}
		bp.mu.Unlock()
		<-bp.readWake
	}
}

func (bp *buffersPipe) writeBuffers(bufs [][]byte, deadline time.Time, onTimeout func()) error {
	bp.mu.Lock()
	// Drop references to the caller's buffers when done.
	defer func() {
		bp.mu.Lock()
		clear(bp.scratch)
		bp.mu.Unlock()
	}()
	nonEmpty := bp.scratch[:0]
	for _, b := range bufs {
		if len(b) > 0 {
			nonEmpty = append(nonEmpty, b)
		}
	}
	bp.scratch = nonEmpty
	if bp.closed {
		err := bp.writeErr
		bp.mu.Unlock()
		return err
	}
	if !deadline.IsZero() && !deadline.After(time.Now()) {
		bp.mu.Unlock()
		return os.ErrDeadlineExceeded
	}
	if len(nonEmpty) == 0 {
		bp.mu.Unlock()
		return nil
	}
	bp.pending = nonEmpty
	bp.flushed = false
	signalChan(bp.readWake)
	bp.mu.Unlock()

	var timer *time.Timer
	var timerC <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			bp.closeWithError(os.ErrDeadlineExceeded, os.ErrDeadlineExceeded)
			if onTimeout != nil {
				onTimeout()
			}
			return os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerC = timer.C
	}

	for {
		bp.mu.Lock()
		if bp.flushed {
			bp.mu.Unlock()
			return nil
		}
		if bp.closed {
			err := bp.writeErr
			bp.mu.Unlock()
			return err
		}
		bp.mu.Unlock()

		select {
		case <-bp.writeWake:
		case <-timerC:
			bp.closeWithError(os.ErrDeadlineExceeded, os.ErrDeadlineExceeded)
			if onTimeout != nil {
				onTimeout()
			}
			return os.ErrDeadlineExceeded
		}
	}
}

func (bp *buffersPipe) Close() error {
	bp.closeInFlight()
	return nil
}

// closeInFlight closes bp like Close, and reports whether a write was in
// flight, i.e. the transport hadn't finished writing the data of the last
// writeBuffers call, e.g. because of flow control. Checking under the same
// lock as the close means that no write can start or finish in between.
func (bp *buffersPipe) closeInFlight() bool {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	inFlight := !bp.flushed
	bp.closeLocked(nil, net.ErrClosed)
	return inFlight
}

func (bp *buffersPipe) closeWithError(readErr, writeErr error) {
	bp.mu.Lock()
	bp.closeLocked(readErr, writeErr)
	bp.mu.Unlock()
}

// closeLocked closes bp. bp.mu must be held.
func (bp *buffersPipe) closeLocked(readErr, writeErr error) {
	if !bp.closed {
		bp.closed = true
		bp.readErr = readErr
		bp.writeErr = writeErr
		bp.pending = nil
		signalChan(bp.readWake)
		signalChan(bp.writeWake)
	}
}

// clientStreamConn adapts a client-side HTTP/2 or HTTP/3 Extended CONNECT
// stream to net.Conn and buffersWriter.
type clientStreamConn struct {
	r      io.ReadCloser
	pw     *buffersPipe
	cancel context.CancelFunc
	// cc is the connection that carries only this stream, or nil when the
	// stream is on a connection that the caller owns, e.g. with
	// Dialer.HTTP3Transport.
	cc         io.Closer
	localAddr  net.Addr
	remoteAddr net.Addr

	writeMu sync.Mutex

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	reading       bool
	writing       bool
	readGen       uint64
	readTimer     *time.Timer
	readTimedOut  bool
	closed        bool

	closeOnce sync.Once
	closeErr  error
}

var (
	_ net.Conn      = (*clientStreamConn)(nil)
	_ buffersWriter = (*clientStreamConn)(nil)
)

func newClientStreamConn(
	r io.ReadCloser,
	pw *buffersPipe,
	cancel context.CancelFunc,
	cc io.Closer,
	localAddr, remoteAddr net.Addr,
) *clientStreamConn {
	return &clientStreamConn{
		r:          r,
		pw:         pw,
		cancel:     cancel,
		cc:         cc,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}
}

func (s *clientStreamConn) Read(p []byte) (int, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	if s.readTimedOut {
		s.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	s.readGen++
	gen := s.readGen
	if !s.readDeadline.IsZero() {
		d := time.Until(s.readDeadline)
		if d <= 0 {
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		s.readTimer = time.AfterFunc(d, func() { s.onReadTimeout(gen) })
	}
	s.reading = true
	s.mu.Unlock()

	n, err := s.r.Read(p)

	s.mu.Lock()
	s.reading = false
	s.readGen++
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	timedOut := s.readTimedOut
	closed := s.closed
	s.mu.Unlock()

	if err != nil {
		if timedOut {
			return n, os.ErrDeadlineExceeded
		}
		if closed {
			return n, net.ErrClosed
		}
	}
	return n, err
}

func (s *clientStreamConn) onReadTimeout(gen uint64) {
	s.mu.Lock()
	if s.closed || !s.reading || s.readGen != gen {
		s.mu.Unlock()
		return
	}
	s.readTimedOut = true
	s.readTimer = nil
	s.mu.Unlock()

	s.abortStream()
}

// abortStream permanently tears down the stream after a read timeout. The
// response body has no deadline of its own, so the only way to interrupt a
// blocked Read is to abort the stream, which also ends the write side.
func (s *clientStreamConn) abortStream() {
	// Close cc before r, as in Close: transportResponseBody.Close can block
	// on cc.wmu if unread bytes remain while a TCP write is stalled, whereas
	// cc.Close closes the underlying net.Conn and unblocks everything. cc
	// carries only this stream.
	_ = s.pw.Close()
	s.cancel()
	if s.cc != nil {
		_ = s.cc.Close()
	}
	_ = s.r.Close()
}

func (s *clientStreamConn) Write(p []byte) (int, error) {
	if err := s.writeBuffers([][]byte{p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *clientStreamConn) writeBuffers(bufs [][]byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	deadline := s.writeDeadline
	s.writing = true
	s.mu.Unlock()

	err := s.pw.writeBuffers(bufs, deadline, s.cancel)

	s.mu.Lock()
	s.writing = false
	s.mu.Unlock()
	return err
}

func (s *clientStreamConn) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.readGen++
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		s.mu.Unlock()

		// Closing pw ends the request body with io.EOF, after the data
		// that was written.
		stalled := s.pw.closeInFlight()
		if s.cc != nil {
			// HTTP/2. Close cc before r: transportResponseBody.Close
			// can block on cc.wmu if unread bytes remain while a TCP
			// write is stalled, whereas cc.Close closes the underlying
			// net.Conn and unblocks everything.
			s.cancel()
			s.closeErr = s.cc.Close()
			_ = s.r.Close()
			return
		}
		// HTTP/3, on a connection that the caller owns. Canceling the
		// request resets the stream, which discards the data that the
		// peer didn't acknowledge yet, e.g. a close message. Do it only
		// to unblock a stalled write.
		if stalled {
			s.cancel()
			s.closeErr = s.r.Close()
			return
		}
		// Otherwise, close r first: quic-go/http3 stops watching the
		// request's context when the response body is closed, so the
		// stream's send side ends with a FIN after the data that was
		// written. cancel still stops transports that rely on it.
		s.closeErr = s.r.Close()
		s.cancel()
	})
	return s.closeErr
}

func (s *clientStreamConn) LocalAddr() net.Addr  { return s.localAddr }
func (s *clientStreamConn) RemoteAddr() net.Addr { return s.remoteAddr }

func (s *clientStreamConn) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

func (s *clientStreamConn) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.readDeadline = t
	var abortNow bool
	if s.reading {
		s.readGen++
		gen := s.readGen
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		if !t.IsZero() {
			d := time.Until(t)
			if d <= 0 {
				s.readTimedOut = true
				abortNow = true
			} else {
				s.readTimer = time.AfterFunc(d, func() { s.onReadTimeout(gen) })
			}
		}
	}
	s.mu.Unlock()

	if abortNow {
		s.abortStream()
	}
	return nil
}

func (s *clientStreamConn) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.writeDeadline = t
	abortNow := s.writing && !t.IsZero() && !t.After(time.Now())
	s.mu.Unlock()

	if abortNow {
		s.pw.closeWithError(os.ErrDeadlineExceeded, os.ErrDeadlineExceeded)
		s.cancel()
	}
	return nil
}
