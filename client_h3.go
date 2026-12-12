// Copyright 2026 The Gorilla WebSocket Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package websocket

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
)

// h3Addr is the net.Addr of a WebSocket connection over HTTP/3. The HTTP/3
// transport doesn't expose the addresses of its QUIC connections.
type h3Addr string

func (a h3Addr) Network() string { return "udp" }
func (a h3Addr) String() string  { return string(a) }

// handshakeH3 opens a WebSocket connection over HTTP/3 with an Extended
// CONNECT request (RFC 9220), using d.HTTP3Transport. hdr must not have the
// :protocol pseudo-header: it is in Request.Proto, as quic-go/http3 expects.
//
// It returns fallback=true when canFallback is set and the dialer should try
// another protocol: when the request fails, or when the server responds with
// 405 Method Not Allowed.
func (d *Dialer) handshakeH3(
	ctx context.Context,
	u *url.URL,
	reqHost string,
	hdr http.Header,
	canFallback bool,
) (conn *Conn, resp *http.Response, fallback bool, err error) {
	bp := newBuffersPipe()
	// The stream outlives ctx, which only bounds the handshake.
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
		Method: http.MethodConnect,
		URL:    u,
		// quic-go/http3 sends Proto as the :protocol pseudo-header of an
		// Extended CONNECT request.
		Proto:         "websocket",
		ProtoMajor:    3,
		ProtoMinor:    0,
		Header:        hdr,
		Body:          bp,
		ContentLength: -1,
		Host:          reqHost,
	}
	req = req.WithContext(streamCtx)

	resp, err = d.HTTP3Transport.RoundTrip(req)
	if err != nil {
		_ = bp.Close()
		if ctx.Err() != nil {
			return nil, nil, false, ctx.Err()
		}
		if canFallback {
			return nil, nil, true, nil
		}
		return nil, nil, false, err
	}

	// closeResp ends the stream when it isn't used for a connection.
	closeResp := func() {
		_ = bp.Close()
		streamCancel()
		streamCancel = nil
		_ = resp.Body.Close()
	}

	if resp.ProtoMajor != 3 {
		closeResp()
		return nil, nil, false, fmt.Errorf("websocket: HTTP3Transport returned a %s response, want HTTP/3", resp.Proto)
	}

	if canFallback && resp.StatusCode == http.StatusMethodNotAllowed {
		closeResp()
		return nil, nil, true, nil
	}

	if d.Jar != nil {
		if rc := resp.Cookies(); len(rc) > 0 {
			d.Jar.SetCookies(u, rc)
		}
	}

	// RFC 9220 Section 3 uses the handshake of RFC 8441, where any 2xx status
	// code indicates success.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Close the request body before reading resp.Body, so that the
		// transport stops sending it and ctx can interrupt io.ReadFull.
		_ = bp.Close()
		buf := make([]byte, 1024)
		n, _ := io.ReadFull(resp.Body, buf)
		closeResp()
		resp.Body = io.NopCloser(bytes.NewReader(buf[:n]))
		return nil, resp, false, ErrBadHandshake
	}

	if !stopStreamAbort() && ctx.Err() != nil {
		closeResp()
		return nil, resp, false, ctx.Err()
	}

	hostPort, _ := hostPortNoPort(u)
	sc := newClientStreamConn(resp.Body, bp, streamCancel, nil, h3Addr(""), h3Addr(hostPort))
	conn = newConn(sc, false, d.ReadBufferSize, d.WriteBufferSize, d.WriteBufferPool, nil, nil)
	if err := d.negotiateClientCompression(resp, conn); err != nil {
		_ = sc.Close()
		streamCancel = nil
		resp.Body = io.NopCloser(bytes.NewReader([]byte{}))
		return nil, resp, false, err
	}

	resp.Body = io.NopCloser(bytes.NewReader([]byte{}))
	conn.subprotocol = resp.Header.Get("Sec-Websocket-Protocol")

	// Ownership of streamCancel has transferred to sc.
	streamCancel = nil

	return conn, resp, false, nil
}
