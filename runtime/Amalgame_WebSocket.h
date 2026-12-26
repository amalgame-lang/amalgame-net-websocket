/*
 * Amalgame Standard Library — Amalgame.Net.WebSocket
 * Copyright (c) 2026 Bastien MOUGET
 * https://github.com/amalgame-lang/Amalgame
 *
 * Provides: WebSocket client (RFC 6455), text frames only.
 *
 * MVP scope:
 *   - ws://host:port/path  (plain TCP)
 *   - wss:// (v0.2.0) through amalgame-tls (OpenSSL): server name and
 *     chain verified, optional client certificate (mTLS)
 *   - Sec-WebSocket-Protocol offer + check, extra request headers
 *     (Authorization: Basic ...), receive with a timeout (v0.2.0)
 *   - Client → Server framing with mask (REQUIRED by RFC)
 *   - Server → Client framing without mask (parser handles both)
 *   - Text frames (opcode 0x1)
 *   - Close handshake (opcode 0x8)
 *   - Auto-pong reply to Ping (opcode 0x9)
 *
 * Out of scope:
 *   - Binary frames (opcode 0x2)
 *   - Continuation frames (multi-fragment messages)
 *   - per-message-deflate negotiation
 *
 * Test strategy: most call paths are exercised via in-process
 * unit tests on the helper layer (SHA-1 + Base64 + framing). A
 * live-server integration test is optional — skipped silently if
 * no `python3` + `websockets` package is on the host.
 */

#ifndef AMALGAME_WEBSOCKET_H
#define AMALGAME_WEBSOCKET_H

#include "_runtime.h"
#include "Amalgame_Net.h"
#include <string.h>
#include <stdint.h>
/* v0.2.0: wss:// through amalgame-tls (OpenSSL). */
#include "Amalgame_Tls.h"
#include <errno.h>
#ifndef _WIN32
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#endif
/* v0.2.0: a write to a connection the server has closed fails with
 * EPIPE instead of killing the process with SIGPIPE. */
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#ifndef AMALGAME_HAS_OPENSSL
/* No OpenSSL: wss:// connections fail at connect time; these stand-ins
 * keep the shared I/O code compiling (they are never reached). */
typedef struct ssl_st SSL;
#define SSL_write(s, b, n)      (-1)
#define SSL_read(s, b, n)       (-1)
#define SSL_get_error(s, n)     (0)
#define SSL_pending(s)          (0)
#define SSL_shutdown(s)         ((void) 0)
#define SSL_free(s)             ((void) 0)
#define SSL_ERROR_WANT_READ     2
#define SSL_ERROR_WANT_WRITE    3
#define SSL_ERROR_SYSCALL       5
#endif

/* ─── SHA-1 (FIPS 180-4) — minimal implementation ──── */
/* Public-domain reference; the only WS-specific use is computing
 * the Sec-WebSocket-Accept value from the client key + the magic
 * GUID. Inline here so the WebSocket header is self-contained
 * (Amalgame.Crypto.Sha256 is SHA-256, different algorithm). */

typedef struct {
    uint32_t state[5];
    uint32_t count[2];
    uint8_t  buffer[64];
} _amws_sha1_ctx;

static inline uint32_t _amws_sha1_rotl(uint32_t v, int b) {
    return (v << b) | (v >> (32 - b));
}

static inline void _amws_sha1_init(_amws_sha1_ctx* c) {
    c->state[0] = 0x67452301; c->state[1] = 0xefcdab89; c->state[2] = 0x98badcfe;
    c->state[3] = 0x10325476; c->state[4] = 0xc3d2e1f0;
    c->count[0] = 0; c->count[1] = 0;
}

static inline void _amws_sha1_compress(uint32_t state[5], const uint8_t b[64]) {
    uint32_t w[80];
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[i*4] << 24) | ((uint32_t)b[i*4+1] << 16)
             | ((uint32_t)b[i*4+2] << 8) | ((uint32_t)b[i*4+3]);
    }
    for (i = 16; i < 80; i++) {
        w[i] = _amws_sha1_rotl(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    }
    uint32_t a = state[0], bv = state[1], c = state[2], d = state[3], e = state[4];
    for (i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (bv & c) | ((~bv) & d);          k = 0x5a827999; }
        else if (i < 40) { f = bv ^ c ^ d;                       k = 0x6ed9eba1; }
        else if (i < 60) { f = (bv & c) | (bv & d) | (c & d);    k = 0x8f1bbcdc; }
        else             { f = bv ^ c ^ d;                       k = 0xca62c1d6; }
        uint32_t t = _amws_sha1_rotl(a, 5) + f + e + k + w[i];
        e = d; d = c; c = _amws_sha1_rotl(bv, 30); bv = a; a = t;
    }
    state[0] += a; state[1] += bv; state[2] += c; state[3] += d; state[4] += e;
}

static inline void _amws_sha1_update(_amws_sha1_ctx* ctx, const uint8_t* data, size_t len) {
    size_t i = (ctx->count[0] >> 3) & 63;
    if ((ctx->count[0] += (uint32_t)(len << 3)) < (uint32_t)(len << 3)) { ctx->count[1]++; }
    ctx->count[1] += (uint32_t)(len >> 29);
    size_t j = 64 - i;
    size_t k = 0;
    if (len >= j) {
        memcpy(&ctx->buffer[i], data, j);
        _amws_sha1_compress(ctx->state, ctx->buffer);
        for (k = j; k + 63 < len; k += 64) { _amws_sha1_compress(ctx->state, &data[k]); }
        i = 0;
    }
    memcpy(&ctx->buffer[i], &data[k], len - k);
}

static inline void _amws_sha1_final(_amws_sha1_ctx* ctx, uint8_t digest[20]) {
    uint8_t finalcount[8];
    int i;
    for (i = 0; i < 8; i++) {
        finalcount[i] = (uint8_t)((ctx->count[(i >= 4 ? 0 : 1)] >> ((3 - (i & 3)) * 8)) & 255);
    }
    uint8_t c = 0x80;
    _amws_sha1_update(ctx, &c, 1);
    while ((ctx->count[0] & 504) != 448) {
        c = 0;
        _amws_sha1_update(ctx, &c, 1);
    }
    _amws_sha1_update(ctx, finalcount, 8);
    for (i = 0; i < 20; i++) {
        digest[i] = (uint8_t)((ctx->state[i >> 2] >> ((3 - (i & 3)) * 8)) & 255);
    }
}

/* ─── Base64 (RFC 4648, no padding control) ────────── */

static const char _amws_b64_chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static inline code_string _amws_base64_encode(const uint8_t* data, size_t len) {
    size_t out_len = 4 * ((len + 2) / 3);
    char* out = (char*) GC_MALLOC(out_len + 1);
    size_t i, j;
    for (i = 0, j = 0; i < len;) {
        uint32_t a = i < len ? data[i++] : 0;
        uint32_t b = i < len ? data[i++] : 0;
        uint32_t c = i < len ? data[i++] : 0;
        uint32_t tri = (a << 16) + (b << 8) + c;
        out[j++] = _amws_b64_chars[(tri >> 18) & 63];
        out[j++] = _amws_b64_chars[(tri >> 12) & 63];
        out[j++] = _amws_b64_chars[(tri >>  6) & 63];
        out[j++] = _amws_b64_chars[ tri        & 63];
    }
    /* Pad with `=` to drop the trailing zero-bytes the loop produced. */
    size_t pad = (3 - (len % 3)) % 3;
    for (i = 0; i < pad; i++) { out[out_len - 1 - i] = '='; }
    out[out_len] = '\0';
    return out;
}

/* Public: SHA-1 → 20 raw bytes, then base64 — what WS computes for
 * Sec-WebSocket-Accept. Exposed so users can verify the handshake
 * value independently if needed (and tests have a hook). */
static inline code_string WebSocket_AcceptKey(code_string clientKey) {
    if (!clientKey) { return code_strdup(""); }
    static const char GUID[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    size_t cklen = strlen(clientKey);
    size_t glen  = strlen(GUID);
    size_t total = cklen + glen;
    uint8_t* concat = (uint8_t*) GC_MALLOC(total);
    memcpy(concat, clientKey, cklen);
    memcpy(concat + cklen, GUID, glen);
    _amws_sha1_ctx ctx;
    _amws_sha1_init(&ctx);
    _amws_sha1_update(&ctx, concat, total);
    uint8_t digest[20];
    _amws_sha1_final(&ctx, digest);
    return _amws_base64_encode(digest, 20);
}

/* ─── WebSocket client struct + ops ────────────────── */

typedef struct AmalgameWebSocket {
    int       _fd;           /* TCP socket fd; -1 when closed */
    code_bool Connected;
    code_string RemoteHost;
    i64         RemotePort;
    code_string Path;
} AmalgameWebSocket;

/* Internal: blocking send-all. Returns 1 on success, 0 on error. */
static inline int _amws_send_all(int fd, const uint8_t* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, (const char*)(buf + sent), (int)(len - sent), MSG_NOSIGNAL);
        if (n <= 0) { return 0; }
        sent += (size_t) n;
    }
    return 1;
}

/* Internal: blocking recv-all. Reads exactly `len` bytes or fails. */
static inline int _amws_recv_all(int fd, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, (char*)(buf + got), (int)(len - got), 0);
        if (n <= 0) { return 0; }
        got += (size_t) n;
    }
    return 1;
}

/* Internal: read one HTTP-style line ending in CRLF. Caps at 4 KiB
 * (enough for any standards-compliant header line). Returns the line
 * without trailing CRLF, or NULL on EOF / error. */
static inline code_string _amws_recv_line(int fd) {
    char* buf = (char*) GC_MALLOC(4096);
    size_t pos = 0;
    while (pos + 1 < 4096) {
        char c;
        ssize_t n = recv(fd, &c, 1, 0);
        if (n <= 0) { return NULL; }
        buf[pos++] = c;
        if (pos >= 2 && buf[pos-2] == '\r' && buf[pos-1] == '\n') {
            buf[pos - 2] = '\0';
            return buf;
        }
    }
    return NULL;
}

/* Internal: generate the 16 random bytes for the client key, base64-
 * encode them. Uses libc rand() seeded once with time(NULL); the
 * key value isn't cryptographically sensitive (it's just nonce
 * material the server echoes back). */
static inline code_string _amws_make_key(void) {
    static int seeded = 0;
    if (!seeded) { srand((unsigned)time(NULL)); seeded = 1; }
    uint8_t k[16];
    int i;
    for (i = 0; i < 16; i++) { k[i] = (uint8_t)(rand() & 0xff); }
    return _amws_base64_encode(k, 16);
}

static inline void WebSocket_Close(AmalgameWebSocket* ws);

/* ─── v0.2.0: per-connection extension (TLS, subprotocol, timeouts) ──
 * AmalgameWebSocket keeps its v0.1 layout. What a connection opened by
 * ConnectEx / ConnectTls / ConnectUrl needs on top of it lives in a
 * side record found by the connection pointer. A TLS connection keeps
 * `_fd = -1` in the base struct, so code compiled against v0.1 (which
 * would write plaintext into it) refuses it instead. The records are
 * uncollectable (they keep their connection alive) until Close. */
typedef struct _amws_ext {
    AmalgameWebSocket* ws;
    int                fd;           /* the real socket */
    SSL*               ssl;          /* NULL for ws:// */
    AmalgameTlsStream* tls;
    code_string        subprotocol;
    int                timed_out;
    struct _amws_ext*  next;
} _amws_ext;

static _amws_ext* _amws_ext_head = NULL;
#ifndef _WIN32
static pthread_mutex_t _amws_ext_lock = PTHREAD_MUTEX_INITIALIZER;
#define _AMWS_LOCK()   pthread_mutex_lock(&_amws_ext_lock)
#define _AMWS_UNLOCK() pthread_mutex_unlock(&_amws_ext_lock)
#else
#define _AMWS_LOCK()
#define _AMWS_UNLOCK()
#endif
static __thread i64 _amws_last_status = 0;

static inline _amws_ext* _amws_ext_find(AmalgameWebSocket* ws) {
    if (!ws || !_amws_ext_head) return NULL;
    _AMWS_LOCK();
    _amws_ext* e = _amws_ext_head;
    while (e && e->ws != ws) e = e->next;
    _AMWS_UNLOCK();
    return e;
}

static inline _amws_ext* _amws_ext_add(AmalgameWebSocket* ws, int fd) {
    _amws_ext* e = (_amws_ext*) GC_MALLOC_UNCOLLECTABLE(sizeof(_amws_ext));
    memset(e, 0, sizeof(*e));
    e->ws = ws; e->fd = fd; e->subprotocol = "";
    _AMWS_LOCK();
    e->next = _amws_ext_head;
    _amws_ext_head = e;
    _AMWS_UNLOCK();
    return e;
}

static inline void _amws_ext_remove(AmalgameWebSocket* ws) {
    _AMWS_LOCK();
    _amws_ext** pp = &_amws_ext_head;
    while (*pp && (*pp)->ws != ws) pp = &(*pp)->next;
    _amws_ext* e = *pp;
    if (e) *pp = e->next;
    _AMWS_UNLOCK();
    if (e) GC_FREE(e);
}

/* The socket of a connection, -1 when closed. */
static inline int _amws_x_fd(AmalgameWebSocket* ws) {
    if (!ws) return -1;
    if (ws->_fd >= 0) return ws->_fd;
    _amws_ext* e = _amws_ext_find(ws);
    return (e && e->ssl) ? e->fd : -1;
}

static inline int _amws_x_send_all(AmalgameWebSocket* ws, const uint8_t* buf, size_t len) {
    _amws_ext* e = ws->_fd < 0 ? _amws_ext_find(ws) : NULL;
    if (!e || !e->ssl) {               /* plain: like _amws_send_all, EINTR retried */
        size_t done = 0;
        while (done < len) {
            ssize_t n = send(ws->_fd, (const char*)(buf + done), (int)(len - done), MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return 0;
            done += (size_t) n;
        }
        return 1;
    }
    size_t sent = 0;
    while (sent < len) {
        int n = SSL_write(e->ssl, buf + sent, (int)(len - sent));
        if (n <= 0) {
            int err = SSL_get_error(e->ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) continue;
            if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
            return 0;
        }
        sent += (size_t) n;
    }
    return 1;
}

static inline int _amws_x_recv_all(AmalgameWebSocket* ws, uint8_t* buf, size_t len) {
    _amws_ext* e = ws->_fd < 0 ? _amws_ext_find(ws) : NULL;
    if (!e || !e->ssl) {
        size_t got = 0;               /* plain: like _amws_recv_all, EINTR retried */
        while (got < len) {
            ssize_t n = recv(ws->_fd, (char*)(buf + got), (int)(len - got), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return 0;
            got += (size_t) n;
        }
        return 1;
    }
    size_t got = 0;
    while (got < len) {
        int n = SSL_read(e->ssl, buf + got, (int)(len - got));
        if (n <= 0) {
            int err = SSL_get_error(e->ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) continue;
            if (err == SSL_ERROR_SYSCALL && errno == EINTR) continue;
            return 0;
        }
        got += (size_t) n;
    }
    return 1;
}

static inline code_string _amws_x_recv_line(AmalgameWebSocket* ws) {
    char* buf = (char*) GC_MALLOC(4096);
    size_t pos = 0;
    while (pos + 1 < 4096) {
        uint8_t c;
        if (!_amws_x_recv_all(ws, &c, 1)) { return NULL; }
        buf[pos++] = (char) c;
        if (pos >= 2 && buf[pos-2] == '\r' && buf[pos-1] == '\n') {
            buf[pos - 2] = '\0';
            return buf;
        }
    }
    return NULL;
}

static inline int _amws_x_send_text_frame(AmalgameWebSocket* ws, code_string text) {
    size_t plen = text ? strlen(text) : 0;
    uint8_t* f = (uint8_t*) GC_MALLOC_ATOMIC(plen + 14);
    size_t hi = 0;
    f[hi++] = 0x81;
    if (plen < 126) {
        f[hi++] = (uint8_t)(0x80 | plen);
    } else if (plen <= 0xffff) {
        f[hi++] = (uint8_t)(0x80 | 126);
        f[hi++] = (uint8_t)((plen >> 8) & 0xff);
        f[hi++] = (uint8_t)(plen & 0xff);
    } else {
        f[hi++] = (uint8_t)(0x80 | 127);
        uint64_t p = plen;
        for (int i = 7; i >= 0; i--) { f[hi++] = (uint8_t)((p >> (i * 8)) & 0xff); }
    }
    uint8_t mask[4];
    for (int i = 0; i < 4; i++) { mask[i] = (uint8_t)(rand() & 0xff); f[hi++] = mask[i]; }
    for (size_t i = 0; i < plen; i++) { f[hi + i] = (uint8_t)(text[i] ^ mask[i & 3]); }
    return _amws_x_send_all(ws, f, hi + plen);     /* one write: frames never split */
}

/* "Authorization: Basic <base64(user:password)>\r\n", for ConnectEx's
 * `headers` (OCPP security profiles 1 and 2). */
static inline code_string WebSocket_BasicAuthHeader(code_string user, code_string password) {
    if (!user) user = "";
    if (!password) password = "";
    size_t ul = strlen(user), pl = strlen(password);
    uint8_t* raw = (uint8_t*) GC_MALLOC_ATOMIC(ul + pl + 2);
    memcpy(raw, user, ul); raw[ul] = ':'; memcpy(raw + ul + 1, password, pl);
    code_string b64 = _amws_base64_encode(raw, ul + pl + 1);
    size_t bl = strlen(b64);
    char* out = (char*) GC_MALLOC_ATOMIC(bl + 26);
    memcpy(out, "Authorization: Basic ", 21);
    memcpy(out + 21, b64, bl);
    memcpy(out + 21 + bl, "\r\n", 3);
    return out;
}

/* HTTP status of the last handshake attempt on this thread: 101 on
 * success, 401 / 400 / 404... when the server refused, 0 when no
 * HTTP answer came (connection refused, DNS, TLS failure). */
static inline i64 WebSocket_LastStatus(void) { return _amws_last_status; }

/* Normalise a caller header block: lines separated by \n or \r\n,
 * each ended with \r\n; empty lines dropped. */
static inline char* _amws_norm_headers(code_string h) {
    if (!h || !h[0]) return "";
    size_t n = strlen(h);
    char* out = (char*) GC_MALLOC_ATOMIC(n * 2 + 3);
    size_t o = 0, start = 0;
    for (size_t i = 0; i <= n; i++) {
        if (i == n || h[i] == '\n') {
            size_t e = i;
            if (e > start && h[e - 1] == '\r') e--;
            if (e > start) {
                memcpy(out + o, h + start, e - start); o += e - start;
                out[o++] = '\r'; out[o++] = '\n';
            }
            start = i + 1;
        }
    }
    out[o] = 0;
    return out;
}

/* Is `tok` one of the comma-separated tokens of `list` (case-insensitive)? */
static inline int _amws_token_in(const char* list, const char* tok) {
    size_t tl = strlen(tok);
    const char* p = list;
    while (p && *p) {
        while (*p == ' ' || *p == ',' || *p == '\t') p++;
        const char* st = p;
        while (*p && *p != ',') p++;
        const char* en = p;
        while (en > st && (en[-1] == ' ' || en[-1] == '\t')) en--;
        if (tl > 0 && (size_t)(en - st) == tl && strncasecmp(st, tok, tl) == 0) return 1;
    }
    return 0;
}

static inline AmalgameWebSocket* _amws_connect_ex(code_string host, i64 port, code_string path,
        code_string protocols, code_string headers, int use_tls,
        code_string ca_file, code_string cert_file, code_string key_file) {
    _amws_last_status = 0;
    if (!host || !host[0]) { return NULL; }
    if (!protocols) protocols = "";
    AmalgameWebSocket* ws = (AmalgameWebSocket*) GC_MALLOC(sizeof(AmalgameWebSocket));
    ws->RemoteHost = host;
    ws->RemotePort = port;
    ws->Path       = (path && path[0]) ? path : "/";
    ws->Connected  = 0;
    ws->_fd        = -1;

    AmalgameTcpClient* tc = TcpClient_Connect(host, port);
    if (!tc || !tc->Connected) { return NULL; }
    _amws_ext* e = _amws_ext_add(ws, tc->_fd);
    if (use_tls) {
#ifdef AMALGAME_HAS_OPENSSL
#ifndef _WIN32
        /* OpenSSL writes with write(2): a closed peer would raise SIGPIPE.
         * Ignore it (as amalgame-net-http's servers do) unless the
         * program installed its own handler. */
        {
            struct sigaction cur;
            if (sigaction(SIGPIPE, NULL, &cur) == 0 && cur.sa_handler == SIG_DFL) signal(SIGPIPE, SIG_IGN);
        }
#endif
        AmalgameTlsConfig* cfg = Amalgame_Tls_TlsConfig_Default();
        if (ca_file && ca_file[0]) cfg->CaBundlePath = ca_file;
        if (cert_file && cert_file[0]) {
            cfg->CertFile = cert_file;
            cfg->KeyFile = (key_file && key_file[0]) ? key_file : cert_file;
        }
        AmalgameTlsContext* ctx = Amalgame_Tls_TlsContext_Client(cfg);
        if (!ctx || !ctx->_ctx) { _amnet_close_socket(tc->_fd); _amws_ext_remove(ws); return NULL; }
        e->tls = Amalgame_Tls_TlsStream_Wrap((i64) tc->_fd, ctx, 0);
        SSL* ssl = e->tls ? (SSL*) e->tls->_ssl : NULL;
        if (!ssl) { _amnet_close_socket(tc->_fd); _amws_ext_remove(ws); return NULL; }
        /* SNI + check that the certificate is for `host` (name or IP). */
        SSL_set_tlsext_host_name(ssl, host);
        X509_VERIFY_PARAM* vp = SSL_get0_param(ssl);
        if (X509_VERIFY_PARAM_set1_ip_asc(vp, host) != 1) {
            X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            SSL_set1_host(ssl, host);
        }
        if (!Amalgame_Tls_TlsStream_Handshake(e->tls)) {
            _amnet_close_socket(tc->_fd); _amws_ext_remove(ws); return NULL;
        }
        e->ssl = ssl;
#else
        _amnet_close_socket(tc->_fd); _amws_ext_remove(ws); return NULL;
#endif
    } else {
        ws->_fd = tc->_fd;
    }

    code_string key = _amws_make_key();
    char* hdrs = _amws_norm_headers(headers);
    size_t cap = strlen(ws->Path) + strlen(host) + strlen(protocols) + strlen(hdrs) + 256;
    char* req = (char*) GC_MALLOC_ATOMIC(cap);
    int rlen = snprintf(req, cap,
        "GET %s HTTP/1.1\r\n"
        "Host: %s:%lld\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "%s%s%s%s\r\n",
        ws->Path, host, (long long) port, key,
        protocols[0] ? "Sec-WebSocket-Protocol: " : "", protocols,
        protocols[0] ? "\r\n" : "", hdrs);
    if (rlen <= 0 || (size_t) rlen >= cap || !_amws_x_send_all(ws, (const uint8_t*) req, (size_t) rlen)) {
        WebSocket_Close(ws);
        return NULL;
    }
    code_string status = _amws_x_recv_line(ws);
    int code = 0;
    if (status) { sscanf(status, "HTTP/1.1 %d", &code); }
    _amws_last_status = code;
    code_string expected = WebSocket_AcceptKey(key);
    code_bool acceptOk = 0;
    code_string chosen = "";
    while (1) {
        code_string line = _amws_x_recv_line(ws);
        if (!line || strlen(line) == 0) { break; }
        const char* colon = strchr(line, ':');
        if (!colon) { continue; }
        size_t nameLen = (size_t)(colon - line);
        const char* v = colon + 1;
        while (*v == ' ' || *v == '\t') { v++; }
        if (nameLen == 20 && strncasecmp(line, "Sec-WebSocket-Accept", 20) == 0) {
            if (strcmp(v, expected) == 0) { acceptOk = 1; }
        } else if (nameLen == 22 && strncasecmp(line, "Sec-WebSocket-Protocol", 22) == 0) {
            chosen = code_strdup(v);
        }
    }
    /* RFC 6455 §4.1: a subprotocol the client did not offer fails the
     * connection. None at all is allowed (the caller decides). */
    if (code != 101 || !acceptOk || (chosen[0] && !_amws_token_in(protocols, chosen))) {
        if (code == 101) _amws_last_status = 0;
        WebSocket_Close(ws);
        return NULL;
    }
    e->subprotocol = chosen;
    ws->Connected = 1;
    return ws;
}

/* Connect: TCP + HTTP upgrade + accept verification. Returns NULL on
 * any failure (bad host, refused, HTTP non-101, missing /
 * mismatched Sec-WebSocket-Accept). On success returns a connected
 * AmalgameWebSocket* ready for SendText / ReceiveText. */
static inline AmalgameWebSocket* WebSocket_Connect(
        code_string host, i64 port, code_string path) {
    if (!host) { return NULL; }
    AmalgameWebSocket* ws = (AmalgameWebSocket*) GC_MALLOC(sizeof(AmalgameWebSocket));
    ws->RemoteHost = host;
    ws->RemotePort = port;
    ws->Path       = path ? path : "/";
    ws->Connected  = 0;
    ws->_fd        = -1;

    AmalgameTcpClient* tc = TcpClient_Connect(host, port);
    if (!tc || !tc->Connected) { return NULL; }
    ws->_fd = tc->_fd;

    /* Send HTTP upgrade request. */
    code_string key = _amws_make_key();
    char req[1024];
    int rlen = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\n"
        "Host: %s:%lld\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n",
        ws->Path, host, (long long)port, key);
    if (rlen <= 0 || !_amws_send_all(ws->_fd, (const uint8_t*)req, (size_t)rlen)) {
        return NULL;
    }

    /* Read status line. */
    code_string status = _amws_recv_line(ws->_fd);
    if (!status || strstr(status, " 101 ") == NULL) {
        return NULL;
    }
    /* Read headers until empty line. Verify Sec-WebSocket-Accept. */
    code_string expected = WebSocket_AcceptKey(key);
    code_bool acceptOk = 0;
    while (1) {
        code_string line = _amws_recv_line(ws->_fd);
        if (!line) { break; }
        if (strlen(line) == 0) { break; }
        /* Case-insensitive header-name match for `Sec-WebSocket-Accept`. */
        const char* colon = strchr(line, ':');
        if (!colon) { continue; }
        size_t nameLen = (size_t)(colon - line);
        if (nameLen == 20 && strncasecmp(line, "Sec-WebSocket-Accept", 20) == 0) {
            const char* v = colon + 1;
            while (*v == ' ' || *v == '\t') { v++; }
            if (strcmp(v, expected) == 0) { acceptOk = 1; }
        }
    }
    if (!acceptOk) { return NULL; }
    ws->Connected = 1;
    return ws;
}

/* Build a masked client → server frame for `text` (opcode 0x1, FIN
 * set). Returns the wire bytes ready for send(). */
static inline int _amws_send_text_frame(int fd, code_string text) {
    size_t plen = text ? strlen(text) : 0;
    uint8_t hdr[14];
    size_t hi = 0;
    hdr[hi++] = 0x81;                              /* FIN + text opcode */
    if (plen < 126) {
        hdr[hi++] = (uint8_t)(0x80 | plen);
    } else if (plen <= 0xffff) {
        hdr[hi++] = (uint8_t)(0x80 | 126);
        hdr[hi++] = (uint8_t)((plen >> 8) & 0xff);
        hdr[hi++] = (uint8_t)(plen & 0xff);
    } else {
        hdr[hi++] = (uint8_t)(0x80 | 127);
        uint64_t p = plen;
        int i;
        for (i = 7; i >= 0; i--) { hdr[hi++] = (uint8_t)((p >> (i * 8)) & 0xff); }
    }
    uint8_t mask[4];
    int i;
    for (i = 0; i < 4; i++) { mask[i] = (uint8_t)(rand() & 0xff); hdr[hi++] = mask[i]; }
    if (!_amws_send_all(fd, hdr, hi)) { return 0; }
    if (plen == 0) { return 1; }
    uint8_t* masked = (uint8_t*) GC_MALLOC(plen);
    for (i = 0; i < (int)plen; i++) { masked[i] = (uint8_t)(text[i] ^ mask[i & 3]); }
    return _amws_send_all(fd, masked, plen);
}

static inline code_bool WebSocket_SendText(AmalgameWebSocket* ws, code_string text) {
    if (!ws || !ws->Connected || _amws_x_fd(ws) < 0) { return 0; }
    /* v0.2.0: through the connection's I/O layer (TLS for wss://), and
     * the frame leaves in one write. */
    (void) _amws_send_text_frame;
    return _amws_x_send_text_frame(ws, text) ? 1 : 0;
}

/* Receive one server → client text frame. Returns the payload as a
 * C string (NUL-terminated). On Close (0x8) or read error: marks
 * the socket disconnected and returns NULL. On Ping (0x9): replies
 * with Pong and recurses to read the next frame. Continuation /
 * binary frames are reported as "" so callers can opt to ignore. */
static inline code_string WebSocket_ReceiveText(AmalgameWebSocket* ws) {
    if (!ws || !ws->Connected || _amws_x_fd(ws) < 0) { return NULL; }
    uint8_t hdr2[2];
    if (!_amws_x_recv_all(ws, hdr2, 2)) { ws->Connected = 0; return NULL; }
    /* int fin = (hdr2[0] >> 7) & 1; — unused in v1; one-frame-per-message. */
    int opcode = hdr2[0] & 0x0f;
    int masked = (hdr2[1] >> 7) & 1;
    uint64_t plen = hdr2[1] & 0x7f;
    if (plen == 126) {
        uint8_t ext[2];
        if (!_amws_x_recv_all(ws, ext, 2)) { ws->Connected = 0; return NULL; }
        plen = ((uint64_t)ext[0] << 8) | ext[1];
    } else if (plen == 127) {
        uint8_t ext[8];
        if (!_amws_x_recv_all(ws, ext, 8)) { ws->Connected = 0; return NULL; }
        plen = 0;
        int i;
        for (i = 0; i < 8; i++) { plen = (plen << 8) | ext[i]; }
    }
    uint8_t mask[4] = {0, 0, 0, 0};
    if (masked) {
        if (!_amws_x_recv_all(ws, mask, 4)) { ws->Connected = 0; return NULL; }
    }
    /* Cap at 16 MiB so a malicious / buggy server can't OOM us. */
    if (plen > 16 * 1024 * 1024) { ws->Connected = 0; return NULL; }
    uint8_t* payload = NULL;
    if (plen > 0) {
        payload = (uint8_t*) GC_MALLOC((size_t)plen + 1);
        if (!_amws_x_recv_all(ws, payload, (size_t)plen)) {
            ws->Connected = 0; return NULL;
        }
        if (masked) {
            uint64_t i;
            for (i = 0; i < plen; i++) { payload[i] ^= mask[i & 3]; }
        }
        payload[plen] = '\0';
    } else {
        payload = (uint8_t*) GC_MALLOC(1);
        payload[0] = '\0';
    }
    if (opcode == 0x1) {                            /* text */
        return (code_string) payload;
    }
    if (opcode == 0x8) {                            /* close */
        ws->Connected = 0;
        return NULL;
    }
    if (opcode == 0x9) {                            /* ping → pong */
        uint8_t pong[14]; size_t hi = 0;
        pong[hi++] = 0x8a;                          /* FIN + pong opcode */
        if (plen < 126) {
            pong[hi++] = (uint8_t)(0x80 | plen);
        } else {
            pong[hi++] = (uint8_t)(0x80 | 126);
            pong[hi++] = (uint8_t)((plen >> 8) & 0xff);
            pong[hi++] = (uint8_t)(plen & 0xff);
        }
        uint8_t mk[4];
        int i;
        for (i = 0; i < 4; i++) { mk[i] = (uint8_t)(rand() & 0xff); pong[hi++] = mk[i]; }
        if (_amws_x_send_all(ws, pong, hi)) {
            if (plen > 0) {
                uint8_t* mp = (uint8_t*) GC_MALLOC((size_t)plen);
                uint64_t i2;
                for (i2 = 0; i2 < plen; i2++) { mp[i2] = (uint8_t)(payload[i2] ^ mk[i2 & 3]); }
                _amws_x_send_all(ws, mp, (size_t)plen);
            }
        }
        /* Recurse for the next non-control frame. */
        return WebSocket_ReceiveText(ws);
    }
    /* Other opcodes (continuation 0x0, binary 0x2, pong 0xa) — v1
     * skips silently with an empty string so the caller doesn't
     * have to special-case. */
    return code_strdup("");
}

static inline void WebSocket_Close(AmalgameWebSocket* ws) {
    if (!ws) { return; }
    _amws_ext* e = _amws_ext_find(ws);
    int fd = _amws_x_fd(ws);
    if (fd >= 0) {
        /* Send Close frame (opcode 0x8) with empty payload + mask. */
        uint8_t frame[6] = { 0x88, 0x80, 0, 0, 0, 0 };
        _amws_x_send_all(ws, frame, 6);
    }
    if (e && e->ssl) { SSL_shutdown(e->ssl); SSL_free(e->ssl); e->ssl = NULL; }
    if (fd >= 0) { _amnet_close_socket(fd); }
    else if (e && e->fd >= 0 && ws->_fd < 0) { _amnet_close_socket(e->fd); }
    if (e) { _amws_ext_remove(ws); }
    ws->_fd = -1;
    ws->Connected = 0;
}

/* ─── v0.2.0 API ───────────────────────────────────────────────────── */

/* ws:// with a list of offered subprotocols ("ocpp2.0.1,ocpp1.6", "" for
 * none) and extra request headers ("Name: value" lines, e.g. from
 * BasicAuthHeader). NULL on failure: LastStatus() tells why. A
 * subprotocol the client did not offer fails the connection. */
static inline AmalgameWebSocket* WebSocket_ConnectEx(code_string host, i64 port, code_string path,
        code_string protocols, code_string headers) {
    return _amws_connect_ex(host, port, path, protocols, headers, 0, "", "", "");
}

/* wss://: TLS (1.2+) with the server certificate verified against
 * caFile (PEM; "" = the system store) AND checked for `host` (DNS name
 * or IP address). certFile / keyFile: a client certificate for mTLS
 * ("" for none; keyFile "" = the key is in certFile). */
static inline AmalgameWebSocket* WebSocket_ConnectTls(code_string host, i64 port, code_string path,
        code_string protocols, code_string headers, code_string caFile,
        code_string certFile, code_string keyFile) {
    return _amws_connect_ex(host, port, path, protocols, headers, 1, caFile, certFile, keyFile);
}

/* ws://host[:port]/path or wss://host[:port]/path (system CA store). */
static inline AmalgameWebSocket* WebSocket_ConnectUrl(code_string url, code_string protocols,
        code_string headers) {
    _amws_last_status = 0;
    if (!url) return NULL;
    int tls = 0;
    const char* p = url;
    if (strncasecmp(p, "wss://", 6) == 0) { tls = 1; p += 6; }
    else if (strncasecmp(p, "ws://", 5) == 0) { p += 5; }
    else return NULL;
    const char* hs = p;
    const char* he;
    if (*p == '[') {                                  /* [IPv6] */
        hs = p + 1;
        he = strchr(hs, ']');
        if (!he) return NULL;
        p = he + 1;
    } else {
        while (*p && *p != ':' && *p != '/' && *p != '?') p++;
        he = p;
    }
    if (he == hs) return NULL;
    char* host = (char*) GC_MALLOC_ATOMIC((size_t)(he - hs) + 1);
    memcpy(host, hs, (size_t)(he - hs)); host[he - hs] = 0;
    i64 port = tls ? 443 : 80;
    if (*p == ':') {
        p++;
        port = 0;
        while (*p >= '0' && *p <= '9') { port = port * 10 + (*p - '0'); p++; }
        if (port <= 0 || port > 65535) return NULL;
    }
    code_string path = (*p == '/' || *p == '?') ? code_strdup(p) : "/";
    if (*p == '?') {                                  /* ws://h?x -> /?x */
        char* q = (char*) GC_MALLOC_ATOMIC(strlen(p) + 2);
        q[0] = '/'; strcpy(q + 1, p); path = q;
    }
    return _amws_connect_ex(host, port, path, protocols, headers, tls, "", "", "");
}

/* Subprotocol the server chose ("" if none, or for a v0.1 Connect). */
static inline code_string WebSocket_Subprotocol(AmalgameWebSocket* ws) {
    _amws_ext* e = _amws_ext_find(ws);
    return e && e->subprotocol ? e->subprotocol : "";
}

static inline code_bool WebSocket_IsTls(AmalgameWebSocket* ws) {
    _amws_ext* e = _amws_ext_find(ws);
    return e && e->ssl ? 1 : 0;
}

/* Like ReceiveText, but waits at most timeoutMs for the next frame to
 * START (< 0: no limit). Returns "" with TimedOut() true when nothing
 * came; "" with IsConnected() false when the connection closed; else
 * the text. A frame that has started is read to its end. */
static inline code_string WebSocket_ReceiveTextTimeout(AmalgameWebSocket* ws, i64 timeoutMs) {
    if (!ws || !ws->Connected) return "";
    _amws_ext* e = _amws_ext_find(ws);
    if (!e) e = _amws_ext_add(ws, ws->_fd);
    e->timed_out = 0;
    int fd = _amws_x_fd(ws);
    if (fd < 0) return "";
    if (timeoutMs >= 0 && !(e->ssl && SSL_pending(e->ssl) > 0)) {
        for (;;) {
#ifdef _WIN32
            WSAPOLLFD pfd; pfd.fd = (SOCKET) fd; pfd.events = POLLRDNORM; pfd.revents = 0;
            int r = WSAPoll(&pfd, 1, (int) timeoutMs);
#else
            struct pollfd pfd; pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
            int r = poll(&pfd, 1, (int) timeoutMs);
#endif
            if (r == 0) { e->timed_out = 1; return ""; }
            if (r < 0 && errno == EINTR) continue;
            break;
        }
    }
    code_string m = WebSocket_ReceiveText(ws);
    return m ? m : "";
}

static inline code_bool WebSocket_TimedOut(AmalgameWebSocket* ws) {
    _amws_ext* e = _amws_ext_find(ws);
    return e && e->timed_out ? 1 : 0;
}

/* Close with a status code (1000 normal, 1001 going away, 4000-4999
 * application) and a reason (UTF-8, at most 123 bytes). */
static inline void WebSocket_CloseWithCode(AmalgameWebSocket* ws, i64 code, code_string reason) {
    if (!ws) return;
    if (_amws_x_fd(ws) >= 0 && ws->Connected) {
        size_t rl = reason ? strlen(reason) : 0;
        if (rl > 123) rl = 123;
        uint8_t f[6 + 125];
        uint8_t mk[4];
        size_t pl = 2 + rl;
        f[0] = 0x88; f[1] = (uint8_t)(0x80 | pl);
        for (int i = 0; i < 4; i++) { mk[i] = (uint8_t)(rand() & 0xff); f[2 + i] = mk[i]; }
        uint8_t p[125];
        p[0] = (uint8_t)((code >> 8) & 0xff); p[1] = (uint8_t)(code & 0xff);
        if (rl) memcpy(p + 2, reason, rl);
        for (size_t i = 0; i < pl; i++) f[6 + i] = (uint8_t)(p[i] ^ mk[i & 3]);
        _amws_x_send_all(ws, f, 6 + pl);
        ws->Connected = 0;
    }
    /* the Close frame is sent; WebSocket_Close below sends none twice */
    _amws_ext* e = _amws_ext_find(ws);
    int fd = _amws_x_fd(ws);
    if (e && e->ssl) { SSL_shutdown(e->ssl); SSL_free(e->ssl); e->ssl = NULL; }
    if (fd >= 0) _amnet_close_socket(fd);
    if (e) _amws_ext_remove(ws);
    ws->_fd = -1;
    ws->Connected = 0;
}

static inline code_bool WebSocket_IsConnected(AmalgameWebSocket* ws) {
    return ws && ws->Connected ? 1 : 0;
}

static inline code_string WebSocket_GetHost(AmalgameWebSocket* ws) {
    return ws ? ws->RemoteHost : (code_string)"";
}

static inline i64 WebSocket_GetPort(AmalgameWebSocket* ws) {
    return ws ? ws->RemotePort : 0;
}

#endif /* AMALGAME_WEBSOCKET_H */
