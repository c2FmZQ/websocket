[![Tests](https://github.com/c2FmZQ/websocket/actions/workflows/pr.yml/badge.svg)](https://github.com/c2FmZQ/websocket/actions/workflows/pr.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/c2FmZQ/websocket.svg)](https://pkg.go.dev/github.com/c2FmZQ/websocket)

# WebSocket (`github.com/c2FmZQ/websocket`)

`github.com/c2FmZQ/websocket` is a fork of [gorilla/websocket](https://github.com/gorilla/websocket) that adds support for:

* **WebSocket over HTTP/2** ([RFC 8441](https://www.rfc-editor.org/rfc/rfc8441) Extended `CONNECT`, including cleartext `h2c`) — both server and client (client opt-in, with optional HTTP/1.1 Upgrade fallback)
* **WebSocket over HTTP/3** ([RFC 9220](https://www.rfc-editor.org/rfc/rfc9220) Extended `CONNECT`) — both server and client, compatible with [`quic-go/http3`](https://pkg.go.dev/github.com/quic-go/quic-go/http3), without depending on it (client opt-in, with optional HTTP/2 and HTTP/1.1 fallback)

`Upgrader.Upgrade` and `Dialer.Dial` / `Dialer.DialContext` return a concrete `*websocket.Conn` across HTTP/1.1, HTTP/2, and HTTP/3, preserving drop-in API compatibility with `gorilla/websocket`—including subprotocol negotiation, `permessage-deflate` compression ([RFC 7692](https://www.rfc-editor.org/rfc/rfc7692)), `PreparedMessage`, `WriteBufferPool`, and JSON helpers.

## Installation

```bash
go get github.com/c2FmZQ/websocket
```

## HTTP/2 & HTTP/3 Server Notes

1. **Enabling Extended `CONNECT` in Go's `net/http` (HTTP/2):**
   Go's standard library `net/http` server disables RFC 8441 (`SETTINGS_ENABLE_CONNECT_PROTOCOL`) by default starting in Go 1.24.

   * **Go 1.28+ ([`golang/go@e29e95265674`](https://github.com/golang/go/commit/e29e952656742101da216fb8ed8e494eee7abe29), [go.dev/issue/53208](https://go.dev/issue/53208)):** Enable Extended `CONNECT` per server via `http.HTTP2Config.EnableConnectProtocol` (not yet in a released Go version as of Go 1.27):

     ```go
     srv := &http.Server{
         Handler: mux,
         HTTP2: &http.HTTP2Config{
             EnableConnectProtocol: true,
         },
     }
     ```

   * **Go 1.24–1.27:** `HTTP2Config.EnableConnectProtocol` is not yet available, and `http2xconnect` cannot be set via `//go:debug`. Set `GODEBUG=http2xconnect=1` in the environment at process startup, or import the `h2xconnect` helper package before any package that imports `net/http`:

     ```go
     import (
         _ "github.com/c2FmZQ/websocket/h2xconnect"
     )
     ```

   (`quic-go/http3.Server` advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` by default.)

2. **Route registration:**
   HTTP/1.1 WebSocket handshakes use `GET`, whereas HTTP/2 and HTTP/3 Extended `CONNECT` handshakes use `CONNECT`. When using method-specific `http.ServeMux` patterns, register both:

   ```go
   mux.HandleFunc("GET /ws", handleWS)
   mux.HandleFunc("CONNECT /ws", handleWS)
   ```

3. **Handler lifetime (differs from `gorilla/websocket`):**
   Over HTTP/2 and HTTP/3, the underlying stream is tied to the lifetime of `http.Handler.ServeHTTP`. The common gorilla pattern of starting read/write goroutines and returning from the handler does **not** work. Keep `ServeHTTP` active for the duration of the WebSocket session and close the connection before returning. `Upgrader.Serve` does both:

   ```go
   func handleWS(w http.ResponseWriter, r *http.Request) {
       upgrader.Serve(w, r, nil, func(conn *websocket.Conn) {
           // Read/write using conn. The connection is closed when this returns.
       })
   }
   ```

   After `Close` returns, the connection's methods return `net.ErrClosed`, so goroutines that still hold it are safe. Returning from the handler *without* calling `Close` while another goroutine uses the connection is a data race with the HTTP server.

4. **Middleware:**
   Any middleware that wraps `http.ResponseWriter` must implement `Unwrap() http.ResponseWriter` so that `http.ResponseController` can reach the stream's deadlines and flushing. Without deadlines, a peer could block the connection forever, so `Upgrade` rejects HTTP/2 and HTTP/3 requests with `500 Internal Server Error` when they are unavailable.

## HTTP/2 Client Notes

* **Opt-in:** By default (`Dialer.Protocols == nil`), `Dialer` uses HTTP/1.1 Upgrade only. Set `Dialer.Protocols` to use RFC 8441 Extended `CONNECT`.
* **HTTP/2 with HTTP/1.1 fallback:** `Dialer` advertises ALPN `["h2", "http/1.1"]` for `wss://` URLs, uses Extended `CONNECT` when the server advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`, and falls back to HTTP/1.1 Upgrade on a fresh connection if the server does not advertise Extended `CONNECT` or responds with `405 Method Not Allowed`:
  ```go
  var p http.Protocols
  p.SetHTTP1(true)
  p.SetHTTP2(true)
  dialer := &websocket.Dialer{Protocols: &p}
  ```
* **HTTP/2 only:** Without `p.SetHTTP1(true)`, `Dialer` requires HTTP/2 and never falls back.
* **Cleartext HTTP/2 (`h2c`) for `ws://` URLs:** call `p.SetUnencryptedHTTP2(true)` (optionally with `p.SetHTTP1(true)` to fall back to HTTP/1.1).
* **Read deadlines:** over HTTP/2, a read deadline that expires while a read is blocked aborts the stream, so the connection can no longer be written to either (for example, to send a close message).
* **Go 1.27 build tag (`-tags http2legacy`):** Go 1.27's `net/http` rejects the `:protocol` header ([go.dev/issue/53208](https://go.dev/issue/53208)), and `golang.org/x/net/http2` wraps `net/http` by default on Go 1.27. Build with `-tags http2legacy` to use the HTTP/2 client on Go 1.27. Without that tag, dials that attempt HTTP/2 fail with `websocket.ErrHTTP2ExtendedConnectUnavailable` (they do not silently fall back).

## HTTP/3 Client Notes

* **Opt-in, bring your own transport:** this package doesn't implement HTTP/3 or depend on `quic-go`. Set `Dialer.HTTP3Transport` to an HTTP/3 `http.RoundTripper` that takes the `:protocol` pseudo-header from `Request.Proto`, such as [`quic-go/http3`](https://pkg.go.dev/github.com/quic-go/quic-go/http3)'s `Transport`. The transport's QUIC and TLS settings and connection reuse apply: HTTP/3 attempts don't use `Dialer.TLSClientConfig`, `NetDial`, `NetDialContext`, or `NetDialTLSContext`. The transport receives the context of `DialContext`, with its values.
* **HTTP/3 first, with fallback:** for `wss://` URLs, `Dialer` tries HTTP/3 Extended `CONNECT` first, and falls back to the protocols in `Dialer.Protocols` (HTTP/1.1 Upgrade when it is `nil`) when the HTTP/3 request fails or the server responds with `405 Method Not Allowed`. Other responses, e.g. `403 Forbidden`, are returned without fallback.
  ```go
  dialer := &websocket.Dialer{HTTP3Transport: &http3.Transport{}}
  ```
* **HTTP/3 only:** set `Dialer.Protocols` to `&http.Protocols{}` to require HTTP/3 and never fall back.
* **Not used:** for `ws://` URLs, or when `Dialer.Proxy` returns a proxy.
* **Fallback delay:** when UDP is blocked, the fallback only happens when the HTTP/3 transport gives up, e.g. after its QUIC handshake timeout. `Dialer.HandshakeTimeout` covers all the attempts.
* **Connection lifetime:** closing a `*websocket.Conn` only closes its stream, after the data that was written, or resets it when a write is blocked, e.g. by flow control. The `Dialer` never closes `HTTP3Transport`.
* **Read deadlines and addresses:** as over HTTP/2, a read deadline that expires while a read is blocked aborts the stream. The transport doesn't expose its QUIC connections, so `RemoteAddr` returns the URL's host and port, and `LocalAddr` an empty address, both with the `udp` network.

## License

BSD-2-Clause (see [LICENSE](LICENSE)).
