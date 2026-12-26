#!/usr/bin/env python3
"""Small WebSocket server for the v0.2.0 client tests (standard library only).

    ws_server.py <port> [certfile keyfile cafile]

Plain ws:// without certificate arguments; wss:// with them (client
certificate optional, its CN reported). Behaviour by request path:

  /auth/<id>   needs "Authorization: Basic <id>:pw", else 401
  /bogus       answers a subprotocol the client did not offer
  anything     accepted

The subprotocol answered is the first of "ocpp1.6, ocpp2.0.1" (server
order) that the client offers. Messages: "info" -> "<proto>|<path>|<cn>",
anything else is echoed. Runs until killed.
"""
import base64, hashlib, socket, ssl, struct, sys, threading

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SERVER_PROTOS = ["ocpp1.6", "ocpp2.0.1"]


def recv_exact(c, n):
    d = b""
    while len(d) < n:
        b = c.recv(n - len(d))
        if not b:
            raise EOFError
        d += b
    return d


def send_frame(c, op, payload):
    h = bytes([0x80 | op])
    n = len(payload)
    if n < 126:
        h += bytes([n])
    elif n < 65536:
        h += bytes([126]) + struct.pack(">H", n)
    else:
        h += bytes([127]) + struct.pack(">Q", n)
    c.sendall(h + payload)


def handle(c, cn):
    try:
        head = b""
        while b"\r\n\r\n" not in head:
            b = c.recv(1)
            if not b:
                return
            head += b
        lines = head.decode().split("\r\n")
        path = lines[0].split(" ")[1]
        hdr = {}
        for l in lines[1:]:
            if ":" in l:
                k, v = l.split(":", 1)
                hdr[k.strip().lower()] = v.strip()
        if path.startswith("/auth/"):
            want = "Basic " + base64.b64encode((path[6:] + ":pw").encode()).decode()
            if hdr.get("authorization") != want:
                c.sendall(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"t\"\r\n"
                          b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                return
        offered = [p.strip() for p in hdr.get("sec-websocket-protocol", "").split(",") if p.strip()]
        proto = next((p for p in SERVER_PROTOS if p in offered), "")
        if path == "/bogus":
            proto = "not-offered"
        acc = base64.b64encode(hashlib.sha1((hdr["sec-websocket-key"] + GUID).encode()).digest()).decode()
        resp = ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {acc}\r\n")
        if proto:
            resp += f"Sec-WebSocket-Protocol: {proto}\r\n"
        c.sendall((resp + "\r\n").encode())
        while True:
            h = recv_exact(c, 2)
            op = h[0] & 0x0F
            n = h[1] & 0x7F
            if n == 126:
                n = struct.unpack(">H", recv_exact(c, 2))[0]
            elif n == 127:
                n = struct.unpack(">Q", recv_exact(c, 8))[0]
            m = recv_exact(c, 4) if h[1] & 0x80 else b"\0\0\0\0"
            p = bytes(b ^ m[i % 4] for i, b in enumerate(recv_exact(c, n)))
            if op == 8:
                send_frame(c, 8, p[:2])
                return
            if op == 9:
                send_frame(c, 10, p)
                continue
            text = p.decode()
            if text == "info":
                send_frame(c, 1, f"{proto}|{path}|{cn}".encode())
            elif text == "ping-me":
                send_frame(c, 9, b"x")
                send_frame(c, 1, b"after-ping")
            else:
                send_frame(c, 1, p)
    except (EOFError, OSError, ssl.SSLError, KeyError, IndexError):
        pass
    finally:
        try:
            c.close()
        except OSError:
            pass


def main():
    port = int(sys.argv[1])
    ctx = None
    if len(sys.argv) > 4:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(sys.argv[2], sys.argv[3])
        ctx.load_verify_locations(sys.argv[4])
        ctx.verify_mode = ssl.CERT_OPTIONAL
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        cn = ""
        if ctx:
            try:
                c = ctx.wrap_socket(c, server_side=True)
                cert = c.getpeercert()
                if cert:
                    for rdn in cert.get("subject", ()):
                        for k, v in rdn:
                            if k == "commonName":
                                cn = v
            except (ssl.SSLError, OSError):
                c.close()
                continue
        threading.Thread(target=handle, args=(c, cn), daemon=True).start()


if __name__ == "__main__":
    main()
