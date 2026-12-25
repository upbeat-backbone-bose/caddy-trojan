# Repository Guidelines

## Project Overview

`caddy-trojan` is a **Caddy v2 plugin** implementing the [Trojan](https://trojan-gfw.github.io/) proxy protocol. It ships as a custom Caddy binary (`cmd/caddy`) and as Docker images, and provides:

- a **Trojan listener wrapper** that sniffs the Trojan handshake on an ordinary TLS port and falls back to serving a normal decoy site when the handshake is absent or invalid (nginx-mimicry),
- a **Trojan HTTP handler** exposing the same protocol over HTTP/2·3 `CONNECT` and over WebSocket,
- a **user store** ("upstream") with an in-memory and a certmagic-persistent backend,
- a chainable **outbound proxy** layer (none / env / SOCKS5 / HTTP CONNECT / UNIX / Shadowsocks / WireGuard / drop / block-domain),
- an **admin API** for adding, deleting and listing users.

Fork of `github.com/imgk/caddy-trojan`; the module path is `github.com/upbeat-backbone-bose/caddy-trojan`. The fork's changes are concentrated in deadlock/hang fixes, panic removal, half-close propagation and the "wake" mechanism — see [Deviations from upstream](#deviations-from-upstream-do-not-revert).

## Architecture & Data Flow

```
Caddy server (cmd/caddy/main.go)
  └─ app.App  (module id "trojan")            app/app.go
       ├─ Upstream  (user store)              app/upstream.go   → trojan.upstream.memory | trojan.upstream.caddy
       └─ Proxy     (outbound chain)           app/proxy*.go     → trojan.proxy.*
  └─ modules/listener  (caddy.listeners.trojan)   ← TLS/Trojan sniff path
  └─ modules/handler   (http.handlers.trojan)     ← CONNECT + WebSocket paths
  └─ modules/admin     (admin.api.trojan)         ← /trojan/users{,/add,/delete}
```

**Wire format** (stream):

```
hex(SHA-224(password)) [56 bytes] | CRLF | CMD(1) | SOCKS-ADDR | CRLF | payload
CMD: 0x01 CONNECT   0x03 UDP ASSOCIATE
ADDR: ATYP(1=IPv4,3=domain,4=IPv6) | ADDR | PORT(2, big endian)
```

**Inbound data flow (TCP/TLS path)** — `modules/listener/listener.go`:

1. `Provision` resolves the `trojan` app, the user store and the default/named proxy (`:48-69`).
2. `WrapListener` starts `go ln.loop()`; each accepted conn gets its own goroutine (`:157-248`).
3. The loop reads `trojan.HeaderLen + 2` bytes **one byte at a time** under a 10 s `sniffTimeout` deadline (`:112`, `:178`). A `0x0a` before the header completes ⇒ **rewind** the bytes (`rawconn.RewindConn`) and hand the conn back to Caddy as a normal HTTP request — this is the decoy site (`:209-214`).
4. The last two bytes must be `0x0d 0x0a` **and** `upstream.Validate(key)` must pass (`:226-227`); otherwise rewind + decoy (`:233`).
5. On success: `trojan.HandleWithDialer(io.Reader(c), io.Writer(c), l.Proxy)` (`:242`), then `upstream.Consume(key, nr, nw)` records traffic (`:246`).

**Relay core** — `pkgs/trojan`:

- `HandleWithDialer` (`pkgs/trojan/trojan.go:56`) reads CMD, the SOCKS address (`pkgs/socks`), and the trailing CRLF, then dispatches to `HandleTCP` or `HandleUDP`.
- `HandleTCP` (`pkgs/trojan/trojan_tcp.go:65`) dials via the `Dialer` seam, allocates **two 32 KiB mmap buffers** (`github.com/imgk/memory-go`), and runs one copy goroutine per direction joined by a one-shot `chan Result`.
- `HandleUDP` (`pkgs/trojan/trojan_udp.go:17`) uses **one** upstream UDP socket per association; the reply frame is rebuilt backwards into the tail of a 259-byte area so request and response layouts match.

**Auth is delegated, not done in `pkgs/`**: `pkgs/trojan.GenKey` (`trojan.go:46`) only derives `hex(SHA-224(password))`; verification lives in the app-layer upstream store (`app/upstream.go:211-217`, `:312-321`), which applies a **uniform 250 ms delay** on both hit and miss so validation is timing-constant.

### Caddy module IDs

| ID | Kind | File |
|---|---|---|
| `trojan` | app | `app/app.go:17` |
| `trojan.upstream.memory` / `trojan.upstream.caddy` | user store | `app/upstream.go:89`, `:249` |
| `trojan.proxy.none` / `.no_proxy` / `.env` / `.env_proxy` / `.socks` / `.http` / `.drop` / `.block_domain` / `.unix` / `.shadowsocks` / `.wireguard` | outbound proxy | `app/proxy*.go` |
| `caddy.listeners.trojan` | listener wrapper | `modules/listener/listener.go:40` |
| `http.handlers.trojan` | HTTP handler | `modules/handler/handler.go:85` |
| `admin.api.trojan` | admin API | `modules/admin/admin.go:23` |

### Caddyfile surface

Global option `trojan` (registered at `app/caddyfile.go:14`) and handler directive `trojan` (`modules/handler/handler.go:30`):

```caddyfile
{
    order trojan before route
    servers :443 {
        listener_wrappers { trojan }
    }
    trojan {
        caddy            # or: memory [caddy]
        no_proxy         # or env_proxy / socks_proxy / http_proxy / unix_proxy / drop / shadowsocks
        users pass1234 word5678
        named_proxy name socks 127.0.0.1:1080
    }
}
:443, example.com {
    trojan { connect_method; websocket }
    file_server { root /var/www/html }
}
```

Sub-directive → JSON module key mapping (`app/caddyfile.go:37-115`, `app/proxy_registry.go`): `no_proxy|none`→`none`, `env_proxy|env`→`env`, `socks_proxy|socks`→`socks`, `http_proxy|http`→`http`, `unix_proxy|unix`→`unix`, `drop|drop_proxy`→`drop`, `shadowsocks|shadowsocks_proxy`→`shadowsocks`, `caddy`→upstream `caddy`, `memory`→upstream `memory`.

> `trojan.proxy.wireguard` and `trojan.proxy.block_domain` are **JSON-only** — no `RegisterProxyParser` entry, so they are unreachable from the Caddyfile.

## Key Directories

| Path | Purpose |
|---|---|
| `pkgs/trojan/` | Protocol core: header parsing, `GenKey`, TCP relay, UDP relay, wake mechanism. **No auth, no logging, no panics.** |
| `pkgs/socks/` | SOCKS5-style address codec (`ATYP+ADDR+PORT`) shared by SOCKS5 and Trojan. |
| `pkgs/websocket/` | Gorilla WebSocket adapter exposing an `io.ReadWriter` with message framing hidden. |
| `pkgs/rawconn/` | `RewindConn` — replays already-sniffed bytes to the next consumer; forwards `tls.ConnectionState`; duck-typed `CloseWrite`. |
| `pkgs/x/` | Zero-copy `[]byte`↔`string` helpers (unsafe) + JSON null-key stripping. |
| `pkgs/domaintree/` | Reverse-domain trie with `*` / `**` wildcard matching, used by the block-domain proxy. |
| `app/` | Caddy app module, upstream (user store), outbound proxies, Caddyfile parser, proxy registry. |
| `modules/listener/` | `caddy.listeners.trojan` — the TLS/Trojan sniff + decoy path. |
| `modules/handler/` | `http.handlers.trojan` — CONNECT and WebSocket paths, rate limiting. |
| `modules/admin/` | `admin.api.trojan` — user management endpoints. |
| `cmd/caddy/` | Custom Caddy entry point (imports `modules/standard` + this repo's `modules.go`). |
| `tools/` | Local gate scripts (`gauntlet.sh`, `mutants.sh`) and the protocol e2e (`e2e/smoke.sh`, `e2e/trojan_client.py`). |
| `.github/workflows/` | `go.yml` (build/vet/test/e2e gate), `release.yml` (release binaries), `docker.yml` (GHCR images). |

## Development Commands

```bash
# build / vet / test (exactly what CI runs)
go build -v -ldflags="-s -w" -trimpath -tags="malloc_syscall" ./...
go vet ./...
go test -count=1 -timeout 300s ./...

# full local gate: build → vet → test → coverage → mutation
bash tools/gauntlet.sh

# mutation gauntlet alone (requires a CLEAN working tree; exits 2 otherwise)
bash tools/mutants.sh

# protocol end-to-end (builds ./dist/e2e-caddy, starts a decoy site + target, asserts
# "correct password forwarded" and "wrong password rejected")
bash tools/e2e/smoke.sh

# build the custom Caddy binary
go build -trimpath -tags "malloc_syscall" -o ./dist/caddy ./cmd/caddy

# build with xcaddy against a LOCAL checkout (must keep the "." — otherwise you ship upstream code)
xcaddy build --with github.com/upbeat-backbone-bose/caddy-trojan=.
```

Release matrix is **linux only**: `amd64`, `arm64`, `386` (`CGO_ENABLED=0`). Do not widen it.

## Code Conventions & Common Patterns

**Error handling**
- Wrap with `%w` when adding context and a sentinel exists (`fmt.Errorf("loading trojan.proxy modules: %w", err)`, `app/app.go:70`); plain `errors.New` for validation / unsupported-feature errors (`app/proxy.go:171`, `:262`).
- Sentinel errors live next to their use: `errInvalidCRLF` (`pkgs/trojan/trojan.go:20`), `errInvalidStorageKey` (`app/upstream.go:43`), `socks.ErrInvalidAddrType` / `ErrInvalidAddrLen` (`pkgs/socks/addr.go:15-16`).
- **`pkgs/` never panics and never logs.** Upstream's `panic(err)` on mmap failure is gone — allocations fail as returned errors (`pkgs/trojan/trojan_tcp.go:66-84`). The only `panic` in the repo is the duplicate-registration guard in `RegisterProxyParser` (`app/proxy_registry.go:14`); the only `recover` is the shutdown-race guard in `MemoryUpstream.sendTask` (`app/upstream.go:150-158`).
- Interface-assertion panics are acceptable for Caddy module type assumptions (`mod.(Upstream)`, `mod.(*app.App)`).

**Logging**
- zap only, obtained from `ctx.Logger(...)`. The house style is `logger.Error(fmt.Sprintf(...))` / `logger.Info(fmt.Sprintf(...))` — not structured fields.

**Concurrency**
- **No `context.Context` in the relay paths.** Cancellation is expressed by closing the connection, setting deadlines, and half-close. `context` appears only around certmagic storage calls.
- `CloseWrite` is duck-typed at every call site via an inline assertion `interface{ CloseWrite() error }` so `*net.TCPConn`, `rawconn.conn` and Gorilla WebSockets all participate.
- One-shot handoff channels (`chan Result`) per relay — the goroutine sends exactly one value, the main goroutine receives exactly one; the channel is never closed.
- `sync.RWMutex` for the user store and block-domain set, `sync.Mutex` + `sync.Once` for the handler rate limiter, buffered channels: listener `conns` cap 8, upstream persistence `ch` cap 16.
- The "wake" mechanism (`pkgs/trojan/wakeable.go`) unblocks a reader stuck on a silent peer by setting an immediate read deadline; it is a no-op on writers without `SetReadDeadline`.

**Buffers & memory**
- Relay buffers come from `github.com/imgk/memory-go` (`memory.Alloc[byte]` / `memory.Free`): TCP 2×32 KiB per connection, UDP 64 KiB + 259 B (+4 B).

**Module wiring**
- Every Caddy module registers itself in an `init()` and exposes `CaddyModule()`; `modules.go` blank-imports the four module packages so registration happens for `cmd/caddy`.
- Proxy types are additionally exposed to the Caddyfile through `RegisterProxyParser` (`app/proxy_registry.go`), which panics on duplicate names.

**Key derivation is protocol-mandated**
- `GenKey` = `hex(SHA-224(password))`, 56 bytes. This is fixed by the Trojan wire format: every client sends that digest, so it **cannot** be replaced with bcrypt/argon2/scrypt without breaking every client. The e2e client mirrors it in `tools/e2e/trojan_client.py:27-42` (with an inline `# codeql[py/weak-sensitive-data-hashing]` suppression). Don't "fix" it.

## Important Files

| File | Why it matters |
|---|---|
| `cmd/caddy/main.go` | Custom Caddy entry point; blank-imports `modules/standard` + this repo. |
| `modules.go` | Blank-import manifest — every new module package must be added here. |
| `app/app.go` | The `trojan` app: JSON shape (`upstream`, `proxy`, `named_proxy`, `users`), provisioning, defaults. |
| `app/upstream.go` | User store; `validateDelay = 250 ms`; `validStorageKey` (56 lowercase hex) rejecting traversal; `trojan/` storage prefix. |
| `app/caddyfile.go` | Global-option parser and the sub-directive → module-key mapping. |
| `app/proxy_registry.go` | `ProxyParser` registry used by the Caddyfile. |
| `modules/listener/listener.go` | Sniff + rewind + decoy logic; `sniffTimeout = 10 s`; accept-error backoff 100 ms. |
| `modules/handler/handler.go` | CONNECT / WebSocket paths, `headerTimeout = 10 s`, origin policy, CONNECT rate limiter (5 fails / 10 s window / 60 s cooldown). |
| `pkgs/trojan/trojan.go` | `HeaderLen = 56`, `GenKey`, `Dialer`, `HandleWithDialer` — the protocol contract. |
| `pkgs/trojan/trojan_tcp.go` | TCP relay, half-close grace window (`wakeGrace = 2 s`), 1-minute drain budget. |
| `pkgs/trojan/trojan_udp.go` | UDP framing and single-socket association (10-minute idle timeout). |
| `pkgs/trojan/wakeable.go` | The wake/deadline mechanism; compile-time `wakeableConn` assertions. |
| `pkgs/rawconn/conn.go` | `RewindConn` — required for the decoy path. |
| `tools/gauntlet.sh` / `tools/mutants.sh` | Local gates; `mutants.sh` **requires a clean tree** and fails if any mutant survives. |
| `tools/e2e/smoke.sh` / `tools/e2e/trojan_client.py` | Protocol-level e2e; the client implements plain TCP only (no WebSocket). |
| `Dockerfile` / `Dockerfiles/Dockerfile` | `full` and `minimal` variants; both build the plugin from **this repo's source** via `--with github.com/upbeat-backbone-bose/caddy-trojan=.` and assert `go version -m /caddy \| grep -q '...caddy-trojan'`. |
| `README.md` | Caddyfile + JSON config reference, admin API usage, rate-limit/DoS notes. |

## Runtime / Tooling Preferences

- **Go is the only runtime.** No Node/Bun/npm/pnpm in this repo — do not add a JS toolchain. The Python and Bash dependencies are confined to `tools/`.
- **Go version comes from `go.mod`** (`go 1.26.12`); CI uses `go-version-file: 'go.mod'`, not a matrix — so the `go` directive *is* the shipped stdlib version. Never let it lag the patched release.
- Every build uses `-tags "malloc_syscall"` and `-trimpath`; release binaries add `-ldflags "-s -w"` and `CGO_ENABLED=0`.
- **Toolchain quirks on this machine (Windows):**
  - Build in an ordinary directory — Go ignores `go.mod` under the system temp root (`%TEMP%`), so cloning into temp and running `go build` fails with "cannot find main module".
  - `tools/e2e/smoke.sh` is `#!/usr/bin/env bash` and needs `python3`; it is only run in Linux CI. On Windows the rejected-handshake path may surface the decoy page instead of a bare close, which changes the client's exit code — do not "fix" the script to satisfy a local Windows run.
  - `bash` here is a Windows-bash emulation: no `.exe` suffix completion, `unzip` absent, `/tmp` unavailable; Windows and POSIX paths are not interchangeable.
- **Docker:** both images run as **root** (no `USER` directive) and build `xcaddy@latest` (unpinned) against a pinned `CADDY_VERSION=v2.11.9`.
- CI pins actions to major tags (`actions/checkout@v7`), not SHAs.
- `dist/` and `.codegraph/` are gitignored; `dist/` holds release binaries and the e2e scratch binary and can be deleted after a release.

## Testing & QA

**Framework:** stdlib `testing` only — no testify, no gomock, no go-cmp. Assertions are hand-written `if got != want { t.Errorf(...) }`.

**Conventions**
- Tests live in the **same package** as the code (`package trojan`, `package app`, …) so unexported identifiers are reachable (`wakeReader`, `allocByteErr`, `errInvalidCRLF`, `h.checkOrigin`).
- Test funcs are `TestXxx`; helpers are lowercase non-`Test` names (`withAllocErr`, `testCertificate`, `newFakeProxy`) or type-named fakes (`mockDialer`, `fakeConn`, `fakeListener`, `memStorage`). Helpers call `t.Helper()`.
- Table-driven where a matrix fits: anonymous struct with a `name` field + `t.Run(tc.name, ...)`, with the `tt := tt` / `tc := tc` capture idiom before `t.Run`.
- **Nearly every test carries a doc comment naming the bug or invariant it pins** — keep that style when adding tests.
- `t.Parallel()` is the default. Omit it only when the test mutates package-level state (e.g. `allocByteErr` in `pkgs/trojan/trojan_test.go:242`, `:281`, `:322` — restored via `t.Cleanup`).
- Error assertions are predominantly **behavioral substring** checks (`"CRLF"`, `"not supported"`); `errors.Is` is used against package sentinels sparingly (`errInvalidCRLF`, `io.EOF`, `os.ErrDeadlineExceeded`).
- Half-close tests need a **real loopback TCP socket** (`net.Pipe` has no `CloseWrite`); use `net.Listen("tcp","127.0.0.1:0")` + `*net.TCPConn`.
- Fakes are preferred over real servers: scripted `fakeConn`/`fakeListener`, `net.Pipe`, `httptest.NewServer`, `httptest.NewRecorder`. TLS is only used in `pkgs/rawconn/conn_test.go` (self-signed ECDSA P-256, `InsecureSkipVerify`).
- Caddy modules are provisioned with `caddy.NewContext(caddy.Context{Context: context.Background()})` and a `defer cancel()`.

**Gates**

| Command | What it enforces |
|---|---|
| `go build ./...` | compiles |
| `go vet ./...` | vet (the known `pkgs/x/utils.go` unsafe warning is filtered, non-fatal) |
| `go test ./...` | unit + integration |
| `go test -race ./...` | race detector — run it for goroutine-heavy changes (the repo's own `gauntlet.sh` does **not** enable `-race`) |
| `bash tools/gauntlet.sh` | build → vet → test → scoped coverage (`./app/...`, `./modules/handler/...`, `./pkgs/trojan/...` only) → mutation |
| `bash tools/mutants.sh` | 5 hand-written mutants across `app/upstream.go`, `modules/handler/handler.go`, `pkgs/trojan/trojan_tcp.go`, `pkgs/trojan/trojan_udp.go`; **a surviving mutant fails the script** |
| `bash tools/e2e/smoke.sh` | protocol e2e: correct password forwarded to the target, wrong password rejected without reaching it |

**Coverage expectations:** there is **no numeric coverage threshold** — `gauntlet.sh` prints `go tool cover -func` but never fails on a number, and `modules/listener`, `pkgs/rawconn`, `pkgs/x` are excluded from the coverage profile. The real bar is: every new behavior gets a test that pins the specific bug it prevents, and the mutation gauntlet stays green.

**Known gaps** (candidates when adding tests): `pkgs/websocket`, `pkgs/socks`, `pkgs/domaintree` have no test files; `GenKey`'s exact digest is only asserted indirectly; the UDP framing is not asserted byte-for-byte; `HandleUDP` currently reports `nw == 0` for bytes written to the client (the writer loop never increments it), which propagates into the traffic counters fed to `upstream.Consume`.

## Deviations from upstream (do not revert)

The fork's `pkgs/` changes are deliberate. When touching these files, preserve the behavior:

- `Handle(r, w)` and the default `netDialer` were **removed**; only `HandleWithDialer` remains — the dialer always comes from the app layer.
- CRLF validation was **added** to both the TCP header (`trojan.go:77-79`) and every UDP packet (`trojan_udp.go:88-91`).
- Upstream's `panic(err)` on mmap failure was **removed**; buffers are allocated up front and errors returned.
- A **half-close grace window** (`wakeGrace = 2 s`) was added so in-flight data drains after a FIN.
- `CloseWrite` is now propagated to the **client** side, not just the upstream side.
- The **wake mechanism** (`pkgs/trojan/wakeable.go`, new file) replaces upstream's unbounded `<-errCh` waits.
- Timeout classification accepts `net.Error.Timeout()` in addition to `os.ErrDeadlineExceeded` (Gorilla hides the latter behind its own `*netError`).
- `pkgs/rawconn` no longer pokes `crypto/tls` internals via `reflect`+`unsafe`; it always replays above the TLS layer, and forwards `ConnectionState()` for Caddy's HTTP/2 listener.
- `pkgs/x.StringToByteSlice` uses `unsafe.StringData` instead of the old pointer-arithmetic form that Go 1.26's vet flags.
