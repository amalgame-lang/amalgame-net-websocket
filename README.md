# amalgame-net-websocket

RFC 6455 **WebSocket client** for [Amalgame](https://github.com/amalgame-lang/Amalgame).
Text frames over TCP (`ws://`) or TLS (`wss://`, since v0.2.0 through
[amalgame-tls](https://github.com/amalgame-lang/amalgame-tls)), subprotocols,
extra handshake headers (Basic auth), receive with a timeout.

Originally shipped in amc's bundled `runtime/Amalgame_WebSocket.h`;
extracted into this external package as part of the v0.7.8
bundled-runtime trim.

## Install

```bash
amc package add net-websocket                  # via the curated index
amc package add github.com/amalgame-lang/amalgame-net-websocket@v0.2.0
```

Requires **amc 0.8.39+** (the `[dependencies]` table pulls amalgame-tls and
amalgame-crypto) and OpenSSL (`libssl-dev`). v0.1.0 needs amc 0.7.7+ and no OpenSSL.

## Surface

```amalgame
import Amalgame.Net.WebSocket

class Program {
    public static void Main() {
        let ws: WebSocket = WebSocket.Connect("echo.websocket.org", 80, "/", "")
        if (ws.IsConnected()) {
            ws.SendText("hello")
            let reply: string = ws.RecvText()
            Console.WriteLine("got: " + reply)
            ws.Close()
        }
    }
}
```

## Subprotocols, headers, `wss://` (v0.2.0)

```amalgame
import Amalgame.Net.WebSocket

// Offer subprotocols (comma-separated) and send extra headers
// ("Name: value", one per line).
let auth: string = WebSocket.BasicAuthHeader("CP0001", "secret")
let ws = WebSocket.ConnectEx("csms.example.com", 80, "/ocpp/CP0001", "ocpp2.0.1,ocpp1.6", auth)
if (ws == null) {
    // refused: WebSocket.LastStatus() gives the HTTP status (401, 404...),
    // 0 when no HTTP answer came (DNS, TCP, TLS, bad 101).
}
let proto: string = WebSocket.Subprotocol(ws)      // "" when the server chose none

// wss:// — CA file ("" = system store), the host name is checked,
// optional client certificate + key (PEM) for mutual TLS.
let s = WebSocket.ConnectTls("csms.example.com", 443, "/ocpp/CP0001", "ocpp2.0.1", "",
                             "/etc/ssl/ca.pem", "/etc/cp/cert.pem", "/etc/cp/key.pem")

// Or from a URL (ws:// or wss://, system CA store for wss).
let u = WebSocket.ConnectUrl("wss://csms.example.com/ocpp/CP0001", "ocpp1.6", auth)

// Receive with a timeout: "" and TimedOut(ws) true when nothing came.
let msg: string = WebSocket.ReceiveTextTimeout(ws, 30000)
if (WebSocket.TimedOut(ws)) { WebSocket.SendText(ws, "...") }

WebSocket.CloseWithCode(ws, 1000, "bye")
```

| Function | |
|---|---|
| `ConnectEx(host, port, path, protocols, headers)` | `ws://` with subprotocols and extra headers; `null` when refused |
| `ConnectTls(host, port, path, protocols, headers, caFile, certFile, keyFile)` | `wss://`; SNI and host name check (DNS name or IP literal) |
| `ConnectUrl(url, protocols, headers)` | `ws://host[:port]/path` or `wss://...` |
| `BasicAuthHeader(user, password)` | `"Authorization: Basic ...\r\n"` |
| `LastStatus()` | HTTP status of this thread's last handshake (101 on success) |
| `Subprotocol(ws)` | the protocol the server chose; a choice not offered fails the connection |
| `IsTls(ws)` | |
| `ReceiveTextTimeout(ws, ms)` / `TimedOut(ws)` | a timeout leaves the connection open |
| `CloseWithCode(ws, code, reason)` | Close frame with a status code |

`Connect`, `SendText`, `ReceiveText`, `Close` and the `AmalgameWebSocket`
struct are unchanged. A frame is sent in one write, so `SendText` from
several threads on the same connection does not interleave frames, but
receiving stays single-reader.

## Scope

- ✅ `ws://` (plain TCP)
- ✅ Text frames (op 0x1)
- ✅ Sec-WebSocket-Accept handshake (in-process SHA-1 + Base64)
- ✅ Server-initiated `Close` frame is honored (`IsConnected()`
  flips to `false`)
- ✅ `wss://` (TLS 1.2/1.3 via amalgame-tls, host name checked, client certificates) — v0.2.0
- ❌ Binary frames (op 0x2)
- ❌ Continuation frames (op 0x0)
- ❌ per-message-deflate extension
- ✅ `Sec-WebSocket-Protocol` offer and check — v0.2.0
- ✅ Extra handshake headers, Basic auth — v0.2.0

Deferred features land when a real consumer needs them.

## Tests

```bash
./tests/run_tests.sh /path/to/amc
```

In-process tests (handshake key against the RFC test vector, error
paths for refused connection / DNS failure) and, when `python3` and
`openssl` are present, the v0.2.0 client against `tests/ws_server.py`
(standard-library Python WebSocket server, `ws://` and `wss://` with
throwaway certificates; ports 18381-18382, override with
`WS_TEST_PORT`). The script takes amalgame-tls and amalgame-crypto from
sibling checkouts or `~/.amalgame/packages`.

## License

Apache-2.0 — see `LICENSE`. No vendored third-party code; TLS is
OpenSSL through amalgame-tls. The
SHA-1 + Base64 implementations are small public-domain references
inlined in `runtime/Amalgame_WebSocket.h`.
