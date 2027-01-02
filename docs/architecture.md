# Architecture

fphttp (`github.com/aarock1234/fphttp/v2`, Go 1.27.5) is a maintained fork of Go's `net/http` that layers real browser TLS, HTTP/2, header, cookie, client-hint, and decompression behavior onto standard `http.Transport` and `http.Client`. When `Transport.Profile` is nil, execution follows upstream `net/http`.

## Package layout

| Path | Ownership |
| --- | --- |
| Root (`package http`) | Forked `net/http` plus fphttp-owned `Profile`, uTLS integration (`utls*.go`, `tls_ownership.go`), HTTP/2 profile wiring (`http2_profile*.go`), request preparation (`request_*.go`, `header_*.go`), Client Hints (`client_hint*.go`, `accept_ch.go`, `critical_ch.go`, `clear_site_data.go`), WebSocket detection (`websocket.go`), and response decompression (`decode.go`). |
| `internal/catalog` (39 Go files) | Browser release catalog (`builds_gen.go` + hand-maintained lists) and immutable per-span `Wire` definitions (ClientHello builders, HTTP/2 prefaces, header layouts, priorities, and per-destination field rules). |
| `internal/fingerprint` | Wire structs shared between root, `internal/http2`, and `internal/catalog` (`HTTP2`, `HPACK`, `Config`, `Field`, header-order indexing, HTTP/1.1 casing, and `HTTP2.Validate`). |
| `internal/http2` | Forked HTTP/2 transport with fphttp-only extensions for peer ALPS settings (`transport_alps.go`), Chromium stream dependency chaining (`transport_dependencies.go`), custom SETTINGS/window/priority framing, and HPACK engine toggles. |
| `internal/httpcommon` | Shared ASCII, gzip, header-map, and ordered request helpers used by root and `internal/http2`. |
| `internal/cmd/*` | Maintainer CLIs: `syncstdlib`, `syncprofiles`, `verifyprofiles`, `checksource`, and `observe`. |
| `cookiejar`, `httptrace`, `httputil`, `httptest`, `cgi`, `fcgi`, `pprof` | Forked stdlib companion subpackages matching root types. |

## Stdlib sync workflow (`internal/cmd/syncstdlib`)

Upstream `net/http` tracks Go `master` at the commit recorded in `.stdlib-version`. Syncs run manually or via `.github/workflows/sync-stdlib.yaml`:

1. **Partial-clone fetch (`upstream.go`)**: Fetches `src/net/http`, `src/internal/profile`, and `src/internal/mediatype` from `https://github.com/golang/go.git` (`--depth=1 --filter=blob:none`), excluding `*_test.go`, `/testdata/`, `httptest/server.go`, `internal/http3/`, and `internal/testcert/`.
2. **Module-boundary normalization (`normalize.go`)**: Normalizes both base and incoming upstream trees identically before merging: strips `//go:linkname` directives, removes runtime-coupled stdlib helpers (`badRoundTrip`, `badServeHTTP`, `transportFromH1Transport`, `getErrChan`/`putErrChan`, `errChanPool`, bodyless `readMIMEHeader`), and rewrites `net/http` and `internal/{godebug,mediatype,profile,nettrace,goexperiment}` imports to `github.com/aarock1234/fphttp/v2/...`.
3. **Staged three-way merge (`merge.go`)**: Runs `git merge-file --stdout --diff3` for every changed file in a temp directory before mutating the checkout. Any merge conflict, new-file collision, or upstream deletion of a locally modified file aborts with the checkout untouched. Intentional local deletions are preserved. On clean merge, `.stdlib-version` is updated.

## Browser catalog & verification pipeline

### Generation (`internal/cmd/syncprofiles`)

`go generate ./internal/catalog` invokes `internal/cmd/syncprofiles -out builds_gen.go` (run daily at `06:00 UTC` by `.github/workflows/sync-profiles.yaml`).

- Imports neither root `http` nor `internal/catalog`, so it still builds and regenerates if `builds_gen.go` is broken.
- Collects official release feeds within `[-since, -through]` (default `2023-01-01` through today UTC), keeping the newest published build per browser major and platform. Responses are cached under the `-through` date and older date caches are pruned after a successful write.
- Release lines without official feeds are maintained by hand beside `builds_gen.go` in `builds_mac_chromium.go` (Dia, Arc), `builds_vivaldi.go` (Vivaldi), `builds_opera.go` (Opera, Opera GX), and `builds_safari.go`.

### Shared immutable `Wire` & `Entry` model (`internal/catalog`)

- `Entry` represents one supported `(Browser, Platform, Version)` release across three engine families: `FamilyChromium` (Chrome, Edge, Brave, Opera, Opera GX, Dia, Arc, Vivaldi), `FamilyFirefox` (Firefox, Firefox ESR), and `FamilySafari` (Safari).
- `Wire` (`wire.go`) holds the shared ClientHello factory (`NewHello`), `fingerprint.HTTP2` preface, pseudo-header order, navigation/subresource/WebSocket header orders, and HTTP/1.1 header casing for an inclusive major-version span (or exact Safari major.minor release).
- Every `Entry` and `Wire` returned by `internal/catalog` is shared and immutable. `Wire.Chromium` and `Wire.Firefox` expose read-only descriptions while `NewHello` and `Entry` methods read private copies.

### Source verification & diagnostics (`internal/cmd/*`)

- **`verifyprofiles`**: Runs three passes and exits non-zero on any finding:
  1. `PROFILE ERROR`: calls `NewProfile` for every cataloged release, verifying build resolution and non-empty `User-Agent`.
  2. `NO SPAN`: verifies no generated Chromium or Firefox major extends beyond hand-written spans.
  3. `MISMATCH` / `DERIVATION ERROR`: fetches pinned upstream release-tag source (cached permanently by URL SHA-256 in `<UserCacheDir>/fphttp/verifyprofiles`) and checks compiled defaults for Chromium (`net/` feature flags, BoringSSL, HTTP/2 constants, Trust Anchor IDs), Brave (Chromium pin and overrides), and Firefox + Android GeckoView preferences. Edge, Opera, Opera GX, Dia, Arc, and Vivaldi are checked via their Chromium major (excluding Chrome Root Store Trust Anchor IDs for Edge). Safari publishes no network source and is verified by captures rather than derivation.
- **`checksource`**: Lists all packages (`go list -json ./...`) and runs `gofmt -l` plus `go vet` over production Go files only (`*_test.go` excluded, no test execution).
- **`observe`**: Exercises `NewProfile` against the first-party wire oracles `https://h1.tls.but.sh/api/network` and `https://h2.tls.but.sh/api/network` and writes raw diagnostic reports (or dumps catalog entries with `-catalog`).

## TLS & uTLS ownership

A `Transport` deep-copies its `Profile` on first use; later edits require a new `Transport` or `Transport.Clone`.

- **ClientHello ownership (`tls_ownership.go`, `utls.go`)**: When `Profile.TLS.NewHello` is set, every origin handshake runs through `utls.UClient(..., utls.HelloCustom)`. `validateTLSOwnership` fails the first request if `Transport.TLSClientConfig` sets any ClientHello-shaping field: `MinVersion`, `MaxVersion`, `CipherSuites`, `CurvePreferences`, or `ClientSessionCache`. All trust, identity, and policy fields (`ServerName`, `InsecureSkipVerify`, `RootCAs`, `Certificates`, `GetClientCertificate`, `VerifyPeerCertificate`, `VerifyConnection`, `KeyLogWriter`, `Rand`, `Time`, `Renegotiation`, `SessionTicketsDisabled`, `DynamicRecordSizingDisabled`, `PreferServerCipherSuites`, `NextProtos`, `EncryptedClientHelloConfigList`, `EncryptedClientHelloRejectionVerify`) are translated by `utlsConfigFromTLS`. Because `crypto/tls` keeps the handshake context unexported inside `CertificateRequestInfo`, `GetClientCertificate` callbacks receive a nil `Context()`.
- **Pre-flight spec validation (`utls_hello.go`)**: Because uTLS panics on the dial goroutine for malformed specs, `validateClientHelloExtensions` rejects nil or typed-nil extensions, multiple session-ticket extensions, pre-initialized session or PSK extensions, a `pre_shared_key` not placed last (RFC 8446 §4.2.11), and any PSK extension other than `*utls.UtlsPreSharedKeyExtension` (such as `FakePreSharedKeyExtension`).
- **Session resumption & ECH (`utls.go`, `utls_policy.go`)**: Each `Transport` owns a private session cache (disabled by `SessionTicketsDisabled`), enabling `AlwaysIncludePSK`, `OmitEmptyPsk`, and `PreferSkipResumptionOnNilExtension` so TLS 1.3 resumption works without putting an empty PSK on initial connections. When real ECH (`EncryptedClientHelloConfigList`) is configured, `requireTLS13` strips versions below TLS 1.3 from `supported_versions` (preserving GREASE) and omits the session cache because uTLS rejects PSK resumption inside a custom ECH ClientHello. GREASE ECH resumes normally.
- **Plaintext record compatibility (`utls_handshake_conn.go`)**: `handshakeConn` wraps the raw `net.Conn` during the plaintext phase and rewrites plaintext TLS record minor versions to `0x0303` before uTLS reads them (matching BoringSSL/NSS and RFC 8446 §5.1 for servers that send `0x0301` after `HelloRetryRequest`). Inspection stops permanently once encrypted records begin (after the final TLS 1.3 `ServerHello` or TLS 1.2 `ChangeCipherSpec`).
- **ALPS & ALPN (`utls.go`, `utls_alps.go`, `internal/http2/transport_alps.go`)**: `filterApplicationProtocols` strips ALPS extensions when HTTP/2 is disallowed and filters ALPN to protocols the transport can speak. On negotiated `h2`, `utlsConn.PeerApplicationSettings()` feeds server ALPS `SETTINGS` frames into `http2.ClientConn.applyPeerApplicationSettings` before the first server `SETTINGS` frame (mirroring Chromium's `SpdySession::ParseAlps`: no ACK sent, extension frames such as `ACCEPT_CH` ignored, non-SETTINGS or ACK frames fail the connection).
- **EKM bridge (`utls_ekm.go`)**: `convertUTLSConnectionState` converts `utls.ConnectionState` into `crypto/tls.ConnectionState` and wires `ExportKeyingMaterial` by setting `crypto/tls.ConnectionState`'s unexported `ekm` field via reflection after verifying field name and signature. Audit `utls_ekm.go` on every Go toolchain upgrade.
- **Bypass boundaries**: HTTPS proxy TLS tunnels use `crypto/tls` with `TLSClientConfig`, and custom `DialTLS`/`DialTLSContext` own TLS entirely; HTTP/2 and header profiles still apply on those connections.

## HTTP/2 profiles, limits & priorities

`Profile.HTTP2` (`fingerprint.HTTP2`) configures initial `SETTINGS` in exact wire order, `ConnectionFlow` (`WINDOW_UPDATE` increment), `InitialStreamID`, `InitPriorityFrames`, and default `HeaderPriority`.

- **Validation (`internal/fingerprint/http2_validate.go`, `http2_profile_limits.go`)**:
  - `Settings` cannot duplicate IDs and must include `ENABLE_PUSH = 0` when non-nil (server push is unsupported).
  - Bounds: `INITIAL_WINDOW_SIZE` in `1..2147483647`, `MAX_FRAME_SIZE` in `16384..16777215`, `MAX_HEADER_LIST_SIZE > 0`, `ENABLE_CONNECT_PROTOCOL` and `NO_RFC7540_PRIORITIES` in `{0, 1}`, odd 31-bit `InitialStreamID`.
  - `NO_RFC7540_PRIORITIES = 1` rejects `InitPriorityFrames`, but intentionally permits an enabled `HeaderPriority` because Firefox 132+ announces `NO_RFC7540_PRIORITIES = 1` while still writing the `PRIORITY` flag on every `HEADERS` frame.
  - `validateProfileHTTP2Limits` rejects an advertised `MAX_HEADER_LIST_SIZE` exceeding the transport's derived response header list limit (`MaxResponseHeaderBytes`, 10 MiB default) so the client never promises headers it will reject.

### Engine HTTP/2 & HPACK profiles

| Engine | Initial `SETTINGS` & connection flow | Priorities & stream dependencies | HPACK & HTTP/2-only fields |
| --- | --- | --- | --- |
| **Chromium** | `HEADER_TABLE_SIZE=65536`, `ENABLE_PUSH=0`, (`MAX_CONCURRENT_STREAMS=1000` through 116), `INITIAL_WINDOW_SIZE=6291456`, `MAX_HEADER_LIST_SIZE=262144`; flow `15663105`. Pseudo-order `:method, :authority, :scheme, :path`. | `ChromiumDependencies` (`transport_dependencies.go`) mirrors `Http2PriorityDependencies`: each profile-prioritized `HEADERS` depends exclusively on the most recently opened stream of equal or higher wire weight (or root `0`). Extensible `Priority` header from Chromium 124+. | Regular indexing; uncapped encoder table (`MaxUint32`); skips no-op table size updates. |
| **Firefox** | Desktop `HEADER_TABLE_SIZE=65536`, `INITIAL_WINDOW_SIZE=131072`; Android GeckoView `4096` / `32768`; `ENABLE_PUSH=0`, `MAX_FRAME_SIZE=16384`; flow `12517377`. Pseudo-order `:method, :path, :authority, :scheme`. | Legacy tree (through 131 / ESR 128): adds `MAX_CONCURRENT_STREAMS=0`, 6 `PRIORITY` frames on streams `3, 5, 7, 9, 11, 13`, `InitialStreamID=15`, document weight `41` on group `13`. Post-tree (132+): `InitialStreamID=3`, root dep, weight `41`; `PRIORITY` flag always set; `NO_RFC7540_PRIORITIES=1` on 132. | `NeverIndexSensitive` (<20 B auth/cookie); uncapped encoder table; always emits table size updates on peer changes; appends `te: trailers` last on HTTP/2 only (except WebSocket/CONNECT). |
| **Safari** | `ENABLE_PUSH=0`, `MAX_CONCURRENT_STREAMS=100`, `INITIAL_WINDOW_SIZE=2097152`, `NO_RFC7540_PRIORITIES=1`; flow `10420225`. Pseudo-order `:method, :scheme, :authority, :path`. | Safari 18 on iPhone sets `HeaderPriority` (weight `255`, non-exclusive) on document navigations (and uncaptured non-`fetch()` subresources; post-SETTINGS-ACK drop on reused connections is not modeled) and omits `HEADERS` priority on `fetch()`; Safari 18 on macOS and Safari 26+ omit `HEADERS` priority and use the extensible `Priority` field. | `NeverIndexSensitive` (<20 B auth/cookie); 4096 encoder table cap; skips no-op table size updates. |

## Request preparation, headers, Client Hints & decoding

### Five-step private-clone pipeline (`request_prepare.go`)

With a `Profile`, `Transport.prepareRequest` never mutates the caller's `*Request` or `Header` (and `restoreCallerRequest` restores `resp.Request` on return). Every non-tunnel request runs five ordered steps on a private clone:

1. **Canonicalize & capture H1 spellings (`header_fold.go`, `request_layout.go`)**: Fold keys to canonical form while recording caller non-canonical spellings into per-request `H1HeaderCase`.
2. **Layer `Profile.Header` (`header_layer.go`)**: Copy missing fields from `Profile.Header`. Caller values always win, including present-but-empty suppression values (`nil`, `[]string{}`, or `[]string{""}`). Sensitive credential headers (`Authorization`, `Proxy-Authorization`, `Www-Authenticate`, `Proxy-Authenticate`, `Cookie`, `Cookie2`) from `Profile.Header` are only layered while every hop in the redirect chain stays on the first hop's host or its subdomains.
3. **Select order & priority (`request_order.go`, `request_priority.go`)**: Choose per-destination header order (`NavigationOrder`, `SubresourceOrder`, or `WebSocketOrder`) and HTTP/2 priority. `HeaderOrderUnlisted` (`"*"`) positions unlisted fields in lexical order so trailing network fields (`Cookie`, `Connection`) stay last.
4. **Generate missing browser fields (`header_generate.go`, `header_fetch.go`, `client_hints.go`)**: Active when `Profile.Header != nil` and the profile carries a catalog release identity:
   - `Accept`, `Accept-Encoding` (Chromium forces `identity` when a non-media request carries `Range`), and media `Range`.
   - `Upgrade-Insecure-Requests` (Chromium/Firefox navigations) and `Sec-Fetch-{Site,Mode,User,Dest}` on potentially trustworthy URLs (Chromium treats `object`/`embed` as navigations; Firefox and Safari load them as subresources).
   - `Origin`, `Referer`, release-specific fields (e.g., Brave `Sec-GPC: 1`), `Connection: keep-alive` on HTTP/1.1 (rewritten to `Proxy-Connection` for Chromium plain-HTTP proxies), extensible `Priority`, and `http2OnlyFields`.
5. **Remove suppressed fields (`header_suppress.go`)**: Delete every present-but-empty field except `User-Agent`, which is left as `[]string{""}` whenever absent or empty so Go's writers never inject `Go-http-client`.

Plain `CONNECT` tunnel requests replace steps 2–4 with `prepareTunnelRequest` (sending only `User-Agent` plus browser-appropriate `Proxy-Connection`/`Connection: keep-alive`).

### Client Hints & credentials (`client_hints.go`, `client_hint_store.go`, `critical_ch.go`, `clear_site_data.go`, `credentials.go`)

- Each `Transport` owns an isolated `clientHintStore` (never shared across `Transport.Clone`).
- Low-entropy Chromium hints (`Sec-Ch-Ua`, `Sec-Ch-Ua-Mobile`, `Sec-Ch-Ua-Platform`) are sent to all potentially trustworthy URLs (except WebSocket handshakes). High-entropy hints are sent only after an origin requests them via `Accept-CH`, on top-level navigations or same-origin subresources.
- On top-level replayable `GET`/`HEAD` navigations, `Critical-CH` triggers at most one automatic restart per origin when newly stored hints were absent on the first attempt.
- `Clear-Site-Data` directives (`"clientHints"`, `"cache"`, `"cookies"`, `"*"`) forget stored origin hints according to release policy and `CredentialsMode` (jar cookies are left untouched).
- `CredentialsDefault` derives cookie behavior from `Destination`: `omit` for `manifest`, `same-origin` for `empty`/`font`/`report`/workers, and `include` for navigations, WebSockets, and remaining subresources.

### Response decompression (`decode.go`)

When fphttp supplied `Accept-Encoding` (from `Profile.Header` or field generation) and `DisableCompression` is false, `decodeResponse` lazily wraps `resp.Body` to undo up to 16 stacked codings (`gzip`, `x-gzip`, `deflate` sniffing zlib RFC 1950 vs raw RFC 1951, `br`, and `zstd` capped at an 8 MiB window per RFC 9659). `206 Partial Content` and writable `101` bodies are never wrapped; on EOF, up to 2 KiB of trailing source bytes are drained so HTTP/1.1 connections remain reusable.

## Safari/iOS & WebSocket wire quirks

### Safari & iOS (`internal/catalog/wire_safari.go`, `hello_safari.go`, `layouts.go`)

Safari's network stack (CFNetwork) is closed source, so Safari wires rest on empirical captures (`tls.but.sh`, `curl-impersonate`, `curl_cffi`, `httpcloak`, external `wafer` iOS 26.5.2 reference), library profiles (`tls-client`, `tlsprint`), and bracketing minor releases verified against Apple release notes:

- **Two ClientHello generations**:
  - `safari18Hello` (macOS 18.4–18.6 and iOS 18.4–18.7; JA4 `t13d2014h2_a09f3c656075_e42f34c56612`): classical TLS 1.0–1.3, `AES_128_GCM` first, BoringSSL 512-byte padding extension. iOS 18.0–18.3 also sent `ENABLE_CONNECT_PROTOCOL=1` in `SETTINGS`, so the iOS wire starts at `18.4`; macOS starts at its first capture, `18.4`. Verified on `tls.but.sh` (2027-01-02): iPhone 18.7.5 (`0f32ff2d`) sends `1:0:0:256` on pre-ACK document navigations and omits `HEADERS` priority on `fetch()`; iPadOS 18.6 (`73b28c9e`/`c95eb1fe`/`38042aed`) and macOS 18.4 (`5054506a`) likewise omit `HEADERS` priority on `fetch()`.
  - `safari26Hello` (macOS 26.0–27.2 and iOS 26.0–27.2; JA4 `t13d2013h2_a09f3c656075_7f0f34a4126d`): adds `X25519MLKEM768`, drops TLS 1.0/1.1, orders `AES_256_GCM` / `ChaCha20` / `AES_128_GCM`, and omits padding because the ML-KEM key share grows the hello past 512 bytes. Zstandard content encoding begins at Safari 26.3.
- **Wire quirks**: Both generations repeat `PSSWithSHA384` consecutively in `signature_algorithms` and end with a 1-byte GREASE extension. Safari sends neither `Upgrade-Insecure-Requests` nor `Sec-Fetch-User` on navigations. macOS and iOS share the ClientHello, HTTP/2 preface, and navigation order, differing only in subresource header order (`Pragma` precedes `Sec-Fetch-Site` on macOS; `Sec-Fetch-Site` precedes `Pragma` on iOS).

### WebSocket opening handshakes (`websocket.go`, `internal/catalog/websocket.go`, `layouts.go`)

A request with zero `Destination` is automatically promoted to `DestinationWebSocket` when it carries `Upgrade: websocket` (RFC 6455) or is an HTTP/2 extended `CONNECT` with `:protocol: websocket` (RFC 8441). Because the root transport rejects `:protocol`, handshakes currently travel over HTTP/1.1.

fphttp **never generates** library-owned protocol headers (`Upgrade`, `Connection`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version`, `Sec-WebSocket-Extensions`, `Sec-WebSocket-Protocol`), since synthesizing them (for example advertising `permessage-deflate` to a caller that cannot decode it) would break framing. The engine's `WebSocketOrder` and `H1HeaderCase` still place and case them where the browser does. When `Request.Initiator` is nil, fphttp models a page on the target's own origin for `Origin` and `Sec-Fetch-Site`.

| Behavior | Chromium (`net/websockets/websocket_stream.cc`, `http_network_transaction.cc`) | Firefox (`WebSocketChannel.cpp`, `nsHttpChannel.cpp`, `SecFetch.cpp`) | Safari (unverified CFNetwork) |
| --- | --- | --- | --- |
| `Accept` | None | `*/*` | None |
| `Accept-Encoding` | Network default (`wss` counts as secure) | Network default | None |
| `Origin` | Always | Always | Always (RFC 6455) |
| `Pragma` / `Cache-Control` | `no-cache` / `no-cache` (`LOAD_BYPASS_CACHE`) | `no-cache` / `no-cache` (`LOAD_BYPASS_CACHE`) | None |
| `Sec-Fetch-*` | None (`URLLoader` unused) | `Sec-Fetch-Mode: websocket`, `Sec-Fetch-Site` (never `none`), `Sec-Fetch-Dest`: `websocket` (<=115) / `empty` (>=116) on trustworthy URLs | None |
| Client Hints / `Referer` / `UIR` | None | None | None |
| Engine extras | Brave `Sec-GPC: 1`; H2 `LOWEST` priority (wire weight `146`, exclusive), no `Priority` header | No `te: trailers` on H2; H2 weight `21` (group `5` on legacy tree), no `Priority` header | `Origin` + `Profile.Header` only; uses subresource order |
| Credentials | `include` | `include` | `include` |
