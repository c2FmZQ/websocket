// Copyright 2026 The Gorilla WebSocket Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package h2xconnect enables HTTP/2 Extended CONNECT (RFC 8441) in GODEBUG
// before net/http initializes, unless http2xconnect is already set in GODEBUG.
//
// In Go 1.24 through Go 1.27, net/http disables RFC 8441 by default unless
// GODEBUG=http2xconnect=1 is present in the environment when net/http
// initializes (and http2xconnect cannot be set via //go:debug). Import this
// package with a blank identifier before any package that imports net/http:
//
//	import (
//		_ "github.com/c2FmZQ/websocket/h2xconnect"
//	)
//
// The setting applies to every net/http HTTP/2 server in the process, and child
// processes inherit it through the environment.
//
// Starting in Go 1.28 (https://go.dev/issue/53208, golang/go commit
// e29e95265674), net/http adds HTTP2Config.EnableConnectProtocol so servers can
// opt in per http.Server without setting GODEBUG:
//
//	srv := &http.Server{
//		Handler: mux,
//		HTTP2: &http.HTTP2Config{
//			EnableConnectProtocol: true,
//		},
//	}
package h2xconnect

import (
	"os"
	"strings"
)

func init() {
	cur := os.Getenv("GODEBUG")
	for _, entry := range strings.Split(cur, ",") {
		if strings.HasPrefix(strings.TrimSpace(entry), "http2xconnect=") {
			return
		}
	}
	if cur == "" {
		_ = os.Setenv("GODEBUG", "http2xconnect=1")
		return
	}
	_ = os.Setenv("GODEBUG", cur+",http2xconnect=1")
}
