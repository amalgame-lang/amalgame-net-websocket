#!/bin/bash
# amalgame-net-websocket — Test Runner. Requires amc 0.9.0+ (amc build
# with a package cache), python3 and openssl for the live-server tests.
#
#   tests/run_tests.sh [amc]
#
# The package depends on amalgame-tls (wss://), which depends on
# amalgame-crypto: both are taken from sibling checkouts
# (../amalgame-tls, ../amalgame-crypto) or from ~/.amalgame/packages.
set -u

if [ $# -ge 1 ]; then AMC="$1"
elif [ -n "${AMC:-}" ]; then :
elif command -v amc >/dev/null 2>&1; then AMC="$(command -v amc)"
else echo "ERROR: amc not found." >&2; exit 2
fi
[ -x "$AMC" ] || { echo "ERROR: amc not executable: $AMC" >&2; exit 2; }
AMC="$(cd "$(dirname "$AMC")" && pwd)/$(basename "$AMC")"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PKG_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BUILD_DIR="$(mktemp -d -t aws-tests-XXXXXX)"
SERVER_PIDS=""
cleanup() { for p in $SERVER_PIDS; do kill "$p" 2>/dev/null; done; rm -rf "$BUILD_DIR"; }
trap cleanup EXIT
PROJ_DIR="$BUILD_DIR/proj"
mkdir -p "$PROJ_DIR"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[0;33m'; NC='\033[0m'
PASS=0; FAIL=0; SKIP=0

echo ""
echo "════════════════════════════════════════════"
echo "  amalgame-net-websocket — Test Suite"
echo "════════════════════════════════════════════"
echo "  amc:     $AMC ($("$AMC" --version 2>&1 | head -1))"
echo "  package: $PKG_ROOT"

# ── dependencies: sibling checkout, else the package cache ──
find_pkg() {
    local name="$1"
    if [ -f "$PKG_ROOT/../$name/amalgame.toml" ]; then
        (cd "$PKG_ROOT/../$name" && pwd); return
    fi
    local d
    d="$(ls -d "$HOME/.amalgame/packages/github.com/amalgame-lang/$name"/*/ 2>/dev/null | sort -V | tail -1)"
    [ -n "$d" ] && (cd "$d" && pwd)
}
TLS_DIR="$(find_pkg amalgame-tls)"
CRYPTO_DIR="$(find_pkg amalgame-crypto)"
if [ -z "$TLS_DIR" ] || [ -z "$CRYPTO_DIR" ]; then
    echo "ERROR: amalgame-tls / amalgame-crypto not found (sibling checkout or ~/.amalgame/packages)" >&2
    exit 2
fi
echo "  tls:     $TLS_DIR"
echo "  crypto:  $CRYPTO_DIR"

# ── a package cache pointing at this checkout and its dependencies ──
FAKE_CACHE="$BUILD_DIR/cache/github.com/amalgame-lang"
pkg_version() { sed -n 's/^version *= *"\(.*\)"/\1/p' "$1/amalgame.toml" | head -1; }
{ echo '[package]'; echo 'name = "websocket-tests"'; echo 'version = "0.0.1"'; echo; echo '[dependencies]'; } > "$PROJ_DIR/amalgame.toml"
: > "$PROJ_DIR/amalgame.lock"
for pair in "amalgame-net-websocket:$PKG_ROOT" "amalgame-tls:$TLS_DIR" "amalgame-crypto:$CRYPTO_DIR"; do
    name="${pair%%:*}"; dir="${pair#*:}"; tag="v$(pkg_version "$dir")"
    mkdir -p "$FAKE_CACHE/$name"
    ln -sfn "$dir" "$FAKE_CACHE/$name/${tag}_deadbeef"
    printf '[[package]]\nname = "%s"\ngit  = "github.com/amalgame-lang/%s"\ntag  = "%s"\nrev  = "deadbeefcafebabe0000000000000000000000ab"\n\n' \
        "$name" "$name" "$tag" >> "$PROJ_DIR/amalgame.lock"
    printf '%s = { git = "github.com/amalgame-lang/%s", tag = "%s" }\n' "$name" "$name" "$tag" >> "$PROJ_DIR/amalgame.toml"
done
export AMALGAME_PACKAGES_DIR="$BUILD_DIR/cache"
echo ""

# build <source.am> <binary-name>: amc build inside the project
build() {
    cp "$SCRIPT_DIR/$1" "$PROJ_DIR/$1"
    (cd "$PROJ_DIR" && "$AMC" build "$1" -o "$2" > "$2.build.log" 2>&1)
    if [ ! -x "$PROJ_DIR/$2" ]; then
        echo -e "  ${RED}FAIL${NC} build of $1"
        grep -v warning "$PROJ_DIR/$2.build.log" | tail -15 | sed 's/^/    /'
        FAIL=$((FAIL + 1)); return 1
    fi
}

# count [PASS] / [FAIL] lines of a test program's output
tally() {
    local out="$1"; local want="$2"
    echo "$out" | grep -E '^\[(PASS|FAIL)\]' | while IFS= read -r l; do
        case "$l" in
            "[PASS]"*) echo -e "  ${GREEN}PASS${NC} ${l#\[PASS\] }" ;;
            *)         echo -e "  ${RED}FAIL${NC} ${l#\[FAIL\] }" ;;
        esac
    done
    local p f
    p=$(echo "$out" | grep -c '^\[PASS\]'); f=$(echo "$out" | grep -c '^\[FAIL\]')
    PASS=$((PASS + p)); FAIL=$((FAIL + f))
    if [ "$p" -ne "$want" ] || [ "$f" -ne 0 ]; then
        if [ "$p" -ne "$want" ]; then
            echo -e "  ${RED}FAIL${NC} expected $want checks, saw $p passing"
            FAIL=$((FAIL + 1))
        fi
        echo "$out" | grep -vE '^\[(PASS|FAIL)\]' | head -10 | sed 's/^/    /'
    fi
}

echo "── Amalgame.Net.WebSocket (no server) ─────"
if build stdlib_websocket.am stdlib_websocket; then
    tally "$("$PROJ_DIR/stdlib_websocket" 2>&1)" 4
fi

echo ""
echo "── v0.2.0 client against tests/ws_server.py ─"
if ! command -v python3 >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
    echo -e "  ${YELLOW}SKIP${NC} python3 and openssl are needed"
    SKIP=$((SKIP + 1))
else
    WS_PORT="${WS_TEST_PORT:-18381}"; WSS_PORT=$((WS_PORT + 1))
    C="$BUILD_DIR/certs"; mkdir -p "$C"
    (
        cd "$C"
        openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=ws-test-ca"
        openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=localhost"
        printf 'subjectAltName=DNS:localhost\n' > srv.ext
        openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile srv.ext
        openssl req -newkey rsa:2048 -nodes -keyout cli.key -out cli.csr -subj "/CN=CP-TLS"
        openssl x509 -req -in cli.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out cli.pem -days 2
    ) > "$BUILD_DIR/certs.log" 2>&1
    python3 "$SCRIPT_DIR/ws_server.py" "$WS_PORT" > "$BUILD_DIR/ws.log" 2>&1 &
    SERVER_PIDS="$SERVER_PIDS $!"
    python3 "$SCRIPT_DIR/ws_server.py" "$WSS_PORT" "$C/srv.pem" "$C/srv.key" "$C/ca.pem" > "$BUILD_DIR/wss.log" 2>&1 &
    SERVER_PIDS="$SERVER_PIDS $!"
    for _ in $(seq 1 50); do
        (exec 3<>"/dev/tcp/127.0.0.1/$WSS_PORT") 2>/dev/null && (exec 3<>"/dev/tcp/127.0.0.1/$WS_PORT") 2>/dev/null && break
        sleep 0.1
    done
    if build client_ex_test.am client_ex_test; then
        tally "$(timeout 60 "$PROJ_DIR/client_ex_test" "$WS_PORT" "$WSS_PORT" "$C/ca.pem" "$C/cli.pem" "$C/cli.key" 2>&1)" 18
    fi
fi

echo ""
echo "────────────────────────────────────────────"
echo -e "  ${GREEN}PASS: $PASS${NC}  |  ${RED}FAIL: $FAIL${NC}  |  ${YELLOW}SKIP: $SKIP${NC}"
echo "────────────────────────────────────────────"
echo ""
[ $FAIL -eq 0 ] && exit 0 || exit 1
