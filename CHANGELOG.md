# Changelog

## v0.2.0

- `wss://` through amalgame-tls: `WebSocket.ConnectTls(host, port, path,
  protocols, headers, caFile, certFile, keyFile)` — CA file or the system
  store, SNI, the certificate is checked for the host (DNS name or IP
  literal), optional client certificate for mutual TLS.
- Subprotocols: `WebSocket.ConnectEx(host, port, path, protocols, headers)`
  offers `Sec-WebSocket-Protocol`; `WebSocket.Subprotocol(ws)` returns the
  server's choice, and a choice that was not offered fails the connection
  (RFC 6455 §4.1).
- Extra handshake headers and `WebSocket.BasicAuthHeader(user, password)`.
- `WebSocket.LastStatus()`: HTTP status of the last handshake on this
  thread (401, 404... when refused, 0 without an HTTP answer).
- `WebSocket.ConnectUrl(url, protocols, headers)` for `ws://` and `wss://`.
- `WebSocket.ReceiveTextTimeout(ws, ms)` / `WebSocket.TimedOut(ws)`.
- `WebSocket.CloseWithCode(ws, code, reason)`.
- `[stdlib.functions]` table in the manifest, so `AmalgameWebSocket` can be
  the type of a field or parameter in Amalgame code.
- A frame is written in one call, so concurrent `SendText` calls on one
  connection do not interleave.
- Reads and writes are restarted after `EINTR` (the GC's stop-the-world
  signals). A write to a connection the server closed fails instead of
  killing the process: `MSG_NOSIGNAL` on plain sockets; for `wss://`,
  SIGPIPE is ignored at the first TLS connection unless the program set
  its own handler (OpenSSL writes with write(2)).
- The manifest declares `amalgame-tls >= 0.3.7` and links `ssl`, `crypto`;
  amc 0.8.39+ is required (0.9.x for the test script).
- Tests: `tests/run_tests.sh` builds with `amc build` and runs the client
  against `tests/ws_server.py` (`ws://` and `wss://`). CI on amc v0.9.5.

Additive: `Connect`, `SendText`, `ReceiveText`, `Close` and the
`AmalgameWebSocket` struct are unchanged.

## v0.1.0

- RFC 6455 client extracted from amc's bundled runtime: text frames over
  plain TCP, in-process SHA-1 + Base64.
